//! Custom plugins and filters, which are Python code.
//!
//! They run in helper processes executing `bridge.py`. Plugins that are only a list of
//! regexes, as most are, run natively instead.

use crate::scan::Snippet;
use crate::settings::Settings;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

pub struct Python {
    init: Value,
    /// Where plugin paths are relative to.
    load_dir: PathBuf,
    workers: Mutex<Workers>,
    /// Signals that a worker is idle again.
    returned: Condvar,
    started: Instant,
    /// How long the first worker took to get ready.
    startup: Duration,
    pub plugins: Vec<Description>,
    /// Whether any filter could reject a file by its name, or something found in it.
    filters_files: bool,
    filters_secrets: bool,
}

/// Helper processes, which scanning threads borrow one at a time.
struct Workers {
    idle: Vec<Worker>,
    total: usize,
}

/// Left over from listing plugins, for `Python::start` to use.
static SPARE: Mutex<Option<Worker>> = Mutex::new(None);

pub struct Description {
    pub secret_type: String,
    pub json: serde_json::Map<String, Value>,
    pub regex_based: bool,
    /// `flags:pattern`, if matching these patterns is all the plugin does.
    pub patterns: Option<Vec<String>>,
    pub verifies: bool,
}

/// What a filter gets to see.
pub struct Finding<'a> {
    pub filename: &'a str,
    pub line: &'a str,
    pub secret: &'a str,
    /// Index of a custom plugin, or `None` for a built-in one.
    pub plugin: Option<usize>,
    pub name: &'a str,
    pub secret_type: &'a str,
}

impl Python {
    /// `None` if the settings don't involve any custom code.
    pub fn start(settings: &Settings, scan_dir: &str) -> Result<Option<Python>, String> {
        let plugins: Vec<Value> = settings
            .plugins
            .iter()
            .filter_map(|p| {
                let c = p.custom.as_ref()?;
                Some(json!({"name": p.name, "path": c.file(), "config": c.arguments()}))
            })
            .collect();
        let filters = settings.custom_filters();
        if plugins.is_empty() && filters.is_empty() {
            return Ok(None);
        }
        let init =
            json!({"op": "init", "plugins": plugins, "filters": filters, "scan_dir": scan_dir});
        let load_dir = std::env::current_dir().map_err(|e| e.to_string())?;

        let mut worker = Worker::start(&load_dir)?;
        let reply = worker.call(&init)?;
        let plugins = reply["plugins"].as_array().into_iter().flatten().map(|p| Description {
            secret_type: p["secret_type"].as_str().unwrap_or_default().into(),
            json: p["json"].as_object().cloned().unwrap_or_default(),
            regex_based: p["regex_based"] == true,
            patterns: p["patterns"]
                .as_array()
                .map(|l| l.iter().filter_map(|s| s.as_str().map(String::from)).collect()),
            verifies: p["verifies"] == true,
        });
        let takes = |names: &[&str]| {
            let mut all = reply["filters"].as_array().into_iter().flatten();
            all.any(|f| names.iter().any(|n| f.as_array().is_some_and(|f| f.contains(&json!(n)))))
        };
        Ok(Some(Python {
            plugins: plugins.collect(),
            filters_files: takes(&["filename"]),
            filters_secrets: takes(&["line", "secret", "context"]),
            startup: worker.startup,
            workers: Mutex::new(Workers { idle: vec![worker], total: 1 }),
            returned: Condvar::new(),
            started: Instant::now(),
            init,
            load_dir,
        }))
    }

    /// The plugins a file defines.
    pub fn classes(path: &str) -> Result<Vec<String>, String> {
        let dir = std::env::current_dir().map_err(|e| e.to_string())?;
        let mut worker = Worker::start(&dir)?;
        let reply = worker.call(&json!({"op": "classes", "path": path}))?;
        *SPARE.lock().unwrap() = Some(worker);
        Ok(reply
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|n| n.as_str().map(String::from))
            .collect())
    }

    /// Runs `plugins` on every line. Returns plugin, line index and secret.
    pub fn scan(
        &self,
        plugins: &[usize],
        filename: &str,
        lines: &[&str],
        eager: bool,
    ) -> Vec<(usize, usize, String)> {
        let reply = self.call(&json!({
            "op": "scan", "plugins": plugins, "filename": filename, "lines": lines, "eager": eager,
        }));
        let parse = |hit: &Value| {
            let (plugin, line) = (hit[0].as_u64()?, hit[1].as_u64()?);
            Some((plugin as usize, line as usize, hit[2].as_str()?.to_string()))
        };
        reply.as_array().into_iter().flatten().filter_map(parse).collect()
    }

    pub fn skips_file(&self, filename: &str) -> bool {
        self.filters_files && self.call(&json!({"op": "filter_file", "filename": filename})) == true
    }

    /// `with_line` and `with_context` include the filters that take those arguments.
    pub fn skips_secret(
        &self,
        f: &Finding,
        context: &Snippet,
        with_line: bool,
        with_context: bool,
    ) -> bool {
        self.filters_secrets
            && self.call(&json!({
                "op": "filter_secret",
                "filename": f.filename,
                "line": f.line,
                "secret": f.secret,
                "plugin": f.plugin,
                "built_in": [f.name, f.secret_type],
                "context": context.to_json(),
                "with_line": with_line,
                "with_context": with_context,
            })) == true
    }

    /// The numeric value of a `VerifiedResult`.
    pub fn verify(&self, plugin: usize, secret: &str, context: Option<&Snippet>) -> u64 {
        let context = context.map(Snippet::to_json);
        let reply = self
            .call(&json!({"op": "verify", "plugin": plugin, "secret": secret, "context": context}));
        reply.as_u64().unwrap_or(2)
    }

    fn borrow(&self) -> Result<Worker, String> {
        let mut workers = self.workers.lock().unwrap();
        loop {
            if let Some(worker) = workers.idle.pop() {
                return Ok(worker);
            }
            // Starting one only pays off once there has been enough work to justify it.
            if self.started.elapsed() > self.startup * workers.total as u32 {
                workers.total += 1;
                drop(workers);
                let mut worker = Worker::start(&self.load_dir)?;
                worker.call(&self.init)?;
                return Ok(worker);
            }
            workers = self.returned.wait_timeout(workers, self.startup).unwrap().0;
        }
    }

    /// Custom code failing must not look like a clean scan, so it ends the program.
    fn call(&self, request: &Value) -> Value {
        let result = self.borrow().and_then(|mut worker| {
            let reply = worker.call(request)?;
            self.workers.lock().unwrap().idle.push(worker);
            self.returned.notify_one();
            Ok(reply)
        });
        result.unwrap_or_else(|e: String| {
            eprintln!("error: custom plugin or filter failed: {e}");
            std::process::exit(1);
        })
    }
}

impl Drop for Python {
    fn drop(&mut self) {
        // Lets all of them exit at once, rather than one after the other.
        if let Ok(workers) = self.workers.get_mut() {
            workers.idle.iter_mut().for_each(|w| w.requests = None);
        }
    }
}

struct Worker {
    /// How long it took to get ready.
    startup: Duration,
    process: Child,
    requests: Option<ChildStdin>,
    replies: BufReader<ChildStdout>,
}

impl Worker {
    fn start(dir: &PathBuf) -> Result<Worker, String> {
        if let Some(spare) = SPARE.lock().unwrap().take() {
            return Ok(spare);
        }
        let started = Instant::now();
        let configured = std::env::var("RUSTY_DETECT_PYTHON").ok();
        let names: Vec<&str> = match &configured {
            Some(name) => vec![name],
            None => vec!["python3", "python"],
        };
        for name in names {
            let spawned = Command::new(name)
                .args(["-c", include_str!("bridge.py")])
                .env("PYTHONIOENCODING", "utf-8")
                .current_dir(dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn();
            let Ok(mut process) = spawned else { continue };
            let mut worker = Worker {
                startup: Duration::ZERO,
                requests: process.stdin.take(),
                replies: BufReader::new(process.stdout.take().expect("stdout is piped")),
                process,
            };
            // Windows has a `python3` that only advertises the app store.
            match worker.call(&json!({"op": "ping"})) {
                Ok(_) => {
                    worker.startup = started.elapsed();
                    return Ok(worker);
                }
                Err(_) => continue,
            }
        }
        Err("custom plugins and filters need Python 3. \
             Set RUSTY_DETECT_PYTHON if it isn't on the PATH"
            .into())
    }

    fn call(&mut self, request: &Value) -> Result<Value, String> {
        let mut message = request.to_string();
        message.push('\n');
        let gone = |_| "Python exited unexpectedly".to_string();
        self.requests
            .as_mut()
            .expect("open until dropped")
            .write_all(message.as_bytes())
            .map_err(gone)?;
        let mut line = String::new();
        self.replies.read_line(&mut line).map_err(gone)?;
        let mut reply: Value =
            serde_json::from_str(&line).map_err(|_| "Python exited unexpectedly")?;
        match reply["error"].as_str() {
            Some(e) => Err(e.to_string()),
            None => Ok(reply["ok"].take()),
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Closing its input makes the helper exit.
        self.requests = None;
        let _ = self.process.wait();
    }
}
