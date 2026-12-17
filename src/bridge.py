"""Runs custom plugins and filters. Started by python.rs, which talks to it in JSON lines."""
import sys

# Otherwise modules in the directory being scanned could pass for the ones below.
sys.path[:] = [p for p in sys.path if p]

import importlib  # noqa: E402
import importlib.util
import inspect
import json
import os
import re
import types
from abc import ABCMeta, abstractmethod


def install_stand_in():
    """Provides the parts of detect_secrets that plugins build on, if it isn't installed."""
    from enum import Enum

    class VerifiedResult(Enum):
        VERIFIED_FALSE = 1
        UNVERIFIED = 2
        VERIFIED_TRUE = 3

    class PotentialSecret:
        def __init__(self, type, filename, secret, line_number=0, is_secret=None, is_verified=False):
            self.type = type
            self.filename = filename
            self.secret_value = secret
            self.line_number = line_number
            self.is_secret = is_secret
            self.is_verified = is_verified

        def __eq__(self, other):
            return (self.type, self.filename, self.secret_value) == (
                other.type, other.filename, other.secret_value)

        def __hash__(self):
            return hash((self.type, self.filename, self.secret_value))

    class CodeSnippet:
        def __init__(self, snippet, start_line, target_index):
            self.lines = snippet
            self.start_line = start_line
            self.target_index = target_index

        @property
        def target_line(self):
            return self.lines[self.target_index]

        @property
        def previous_line(self):
            if self.target_index == 0 or len(self.lines) < self.target_index:
                return ''
            return self.lines[self.target_index - 1]

        def __str__(self):
            return '\n'.join(self.lines)

        def __iter__(self):
            return iter(self.lines)

    class BasePlugin(metaclass=ABCMeta):
        @property
        @abstractmethod
        def secret_type(self):
            raise NotImplementedError

        @abstractmethod
        def analyze_string(self, string):
            raise NotImplementedError

        def analyze_line(self, filename, line, line_number=0, context=None, **kwargs):
            return {
                PotentialSecret(self.secret_type, filename, match, line_number)
                for match in self.analyze_string(line, **kwargs)
            }

        def verify(self, secret):
            return VerifiedResult.UNVERIFIED

        def json(self):
            return {'name': self.__class__.__name__}

    class RegexBasedDetector(BasePlugin, metaclass=ABCMeta):
        @property
        @abstractmethod
        def denylist(self):
            raise NotImplementedError

        def analyze_string(self, string):
            for regex in self.denylist:
                for match in regex.findall(string):
                    if isinstance(match, tuple):
                        yield from filter(bool, match)
                    else:
                        yield match

        @staticmethod
        def build_assignment_regex(prefix_regex, secret_keyword_regex, secret_regex):
            quote = r'(?:"|\'|)'
            return re.compile(
                r'(?:(?<=\W)|(?<=^))(?:\[|)' + quote + prefix_regex + '(?:_|-|)'
                + secret_keyword_regex + quote + r'(?:\]|)(?: *)(?:=|:|:=|=>| +|::)(?: *)'
                + quote + secret_regex + quote,
                flags=re.IGNORECASE,
            )

    contents = {
        'detect_secrets': {},
        'detect_secrets.constants': {'VerifiedResult': VerifiedResult},
        'detect_secrets.core': {},
        'detect_secrets.core.plugins': {'Plugin': BasePlugin},
        'detect_secrets.core.plugins.util': {'Plugin': BasePlugin},
        'detect_secrets.core.potential_secret': {'PotentialSecret': PotentialSecret},
        'detect_secrets.plugins': {},
        'detect_secrets.plugins.base': {
            'BasePlugin': BasePlugin,
            'RegexBasedDetector': RegexBasedDetector,
        },
        'detect_secrets.util': {},
        'detect_secrets.util.code_snippet': {'CodeSnippet': CodeSnippet},
    }
    for name, attributes in contents.items():
        module = types.ModuleType(name)
        module.__path__ = []
        module.__dict__.update(attributes)
        sys.modules[name] = module
        parent, _, child = name.rpartition('.')
        if parent:
            setattr(sys.modules[parent], child, module)


def load_file(path):
    if not os.path.isfile(path):
        raise FileNotFoundError('no such file: ' + path)
    name = os.path.splitext(os.path.basename(path))[0]
    spec = importlib.util.spec_from_file_location(name, path)
    if not spec:
        raise ImportError('not a Python file: ' + path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.__path__ = os.path.abspath(path)
    return module


def plugin_classes(path):
    module = load_file(path)
    return [
        item for name, item in ((n, getattr(module, n)) for n in dir(module) if n[0] != '_')
        if inspect.isclass(item) and issubclass(item, BasePlugin)
        and isinstance(item.secret_type, str)
    ]


def parameters(function):
    """Names it takes, and which of those it can't do without."""
    names, needed = [], []
    for p in inspect.signature(function).parameters.values():
        if p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY):
            names.append(p.name)
            if p.default is p.empty:
                needed.append(p.name)
    return names, needed


class Filter:
    def __init__(self, path):
        if path.startswith('file://'):
            file, _, name = path[len('file://'):].partition('::')
            module = load_file(file)
        else:
            module_path, _, name = path.rpartition('.')
            module = importlib.import_module(module_path)
        self.function = getattr(module, name)
        if not callable(self.function):
            raise TypeError(path + ' is not a function')
        self.names, self.needed = parameters(self.function)

    def fires(self, required, available):
        """Filters run at the stage that offers `required`, if it offers all they need."""
        if required not in self.names or not set(self.needed) <= set(available):
            return False
        return bool(self.function(**{n: available[n] for n in self.names if n in available}))


def describe(plugin):
    cls = type(plugin)
    patterns = None
    if (
        isinstance(plugin, RegexBasedDetector)
        and cls.analyze_string is RegexBasedDetector.analyze_string
        and cls.analyze_line is BasePlugin.analyze_line
    ):
        plugin.denylist = denylist = list(plugin.denylist)
        simple = re.IGNORECASE | re.MULTILINE | re.DOTALL | re.UNICODE
        if all(
            isinstance(r, re.Pattern) and isinstance(r.pattern, str) and not r.flags & ~simple
            for r in denylist
        ):
            patterns = [
                ''.join(c for c, f in (('i', re.I), ('m', re.M), ('s', re.S)) if r.flags & f)
                + ':' + r.pattern
                for r in denylist
            ]
    return {
        'secret_type': plugin.secret_type,
        'json': plugin.json(),
        'regex_based': isinstance(plugin, RegexBasedDetector),
        'patterns': patterns,
        'verifies': cls.verify is not BasePlugin.verify,
    }


def built_in(name, secret_type):
    """What filters receive as `plugin` for detectors that don't live in Python."""
    if name not in stand_ins:
        for cls in (PLUGIN_CLASSES() if PLUGIN_CLASSES else {}).values():
            if cls.__name__ == name:
                stand_ins[name] = cls()
                break
        else:
            stand_ins[name] = type(name, (BasePlugin,), {
                'secret_type': secret_type,
                'analyze_string': lambda self, string: iter(()),
            })()
    return stand_ins[name]


def snippet(context):
    return CodeSnippet(context['lines'], context['start_line'], context['target_index'])


def snippet_at(lines, index):
    start = max(index - 5, 0)
    return CodeSnippet(lines[start:index + 6], start, index - start)


def handle(request):
    op = request['op']
    if op == 'ping':
        return True
    if op == 'init':
        for item in request['plugins']:
            for cls in plugin_classes(item['path']):
                if cls.__name__ == item['name']:
                    break
            else:
                raise LookupError('no plugin named {name} in {path}'.format(**item))
            plugins.append(cls(**item['config']))
        filters.extend(Filter(path) for path in request['filters'])
        os.chdir(request['scan_dir'])
        return {
            'plugins': [describe(p) for p in plugins],
            'filters': [f.names for f in filters],
        }

    if op == 'classes':
        return [c.__name__ for c in plugin_classes(request['path'])]

    if op == 'scan':
        lines, found = request['lines'], []
        for number in request['plugins']:
            plugin = plugins[number]
            if type(plugin).analyze_line is BasePlugin.analyze_line:
                # Verification, the other thing it does, is up to the caller here.
                for index, line in enumerate(lines):
                    for secret in plugin.analyze_string(line.rstrip()):
                        found.append([number, index, secret])
                continue
            names, _ = parameters(plugin.analyze_line)
            for index, line in enumerate(lines):
                arguments = {
                    'filename': request['filename'],
                    'line': line.rstrip(),
                    'line_number': index + 1,
                    'context': snippet_at(lines, index),
                }
                if request['eager']:
                    arguments['enable_eager_search'] = True
                arguments = {k: v for k, v in arguments.items() if k in names}
                for secret in plugin.analyze_line(**arguments) or ():
                    found.append([number, index, secret.secret_value])
        return found

    if op == 'filter_file':
        return any(f.fires('filename', {'filename': request['filename']}) for f in filters)

    if op == 'filter_secret':
        number = request['plugin']
        available = {k: request[k] for k in ('filename', 'line')}
        context = {'context': snippet(request['context'])}
        secret = {
            'secret': request['secret'],
            'plugin': built_in(*request['built_in']) if number is None else plugins[number],
        }
        stages = [('secret', {**available, **secret})]
        if request['with_line']:
            stages.append(('line', {**available, **context}))
        if request['with_context']:
            stages.append(('context', {**available, **secret, **context}))
        return any(f.fires(*stage) for stage in stages for f in filters)

    if op == 'verify':
        plugin = plugins[request['plugin']]
        available = {'secret': request['secret']}
        if request['context']:
            available['context'] = snippet(request['context'])
        names, needed = parameters(plugin.verify)
        if not set(needed) <= set(available):
            return UNVERIFIED
        try:
            result = plugin.verify(**{k: v for k, v in available.items() if k in names})
        except OSError:  # includes every `requests` exception
            return UNVERIFIED
        return result.value if result else UNVERIFIED

    raise ValueError(op)


# Anything plugins print must not end up in the middle of a reply.
replies = os.fdopen(os.dup(1), 'wb')
os.dup2(2, 1)

try:
    importlib.import_module('detect_secrets.plugins.base')
    PLUGIN_CLASSES = importlib.import_module(
        'detect_secrets.core.plugins.util').get_mapping_from_secret_type_to_class
except ImportError:
    install_stand_in()
    PLUGIN_CLASSES = None
from detect_secrets.plugins.base import BasePlugin, RegexBasedDetector  # noqa: E402
from detect_secrets.util.code_snippet import CodeSnippet  # noqa: E402

UNVERIFIED = 2
plugins, filters, stand_ins = [], [], {}

for message in sys.stdin.buffer:
    try:
        reply = {'ok': handle(json.loads(message))}
    except Exception as e:
        hint = ''
        if isinstance(e, ImportError) and not PLUGIN_CLASSES and 'detect_secrets' in str(e):
            hint = ' (this plugin needs the original package: pip install detect-secrets)'
        reply = {'error': '{}: {}{}'.format(type(e).__name__, e, hint)}
    replies.write(json.dumps(reply).encode() + b'\n')
    replies.flush()
