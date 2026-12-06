// Python import data for the bare-import phantom check (Phase 23).
//
// Two tables, both ported from named sources, nothing guessed:
//
// 1. IMPORT_ALIASES: import-name to distribution-name renames, ported
//    verbatim from phantom-deps (hahahahahahahahah6/phantom-deps, MIT,
//    src/phantom_deps/collect.py IMPORT_ALIASES, read December 6, 2026).
//    Upstream's own note applies here too: every mapped name is still
//    verified against the real registry, so a wrong guess only costs
//    an extra lookup, never a wrong verdict. One line of documentation
//    per entry says why the rename exists.
// 2. PYTHON_STDLIB_MODULES: the Python standard library top-level
//    module names, taken verbatim from the local Python's
//    sys.stdlib_module_names (CPython 3.12.3, read December 6, 2026).
//    Bare imports of these names are never looked up: they ship with
//    Python, not from PyPI. A snapshot is embedded because this code
//    runs on Vercel serverless, where no Python interpreter exists to
//    ask at scan time. Refresh it when the target Python moves: the
//    set changes slowly (new modules arrive, removals are rare and
//    announced in the CPython changelog), and a stale entry only ever
//    skips a lookup, never creates a finding.

/** Import name to PyPI distribution name, for modules whose import
 *  name differs from the package you install. Ported verbatim from
 *  phantom-deps collect.py IMPORT_ALIASES. */
export const IMPORT_ALIASES: Record<string, string> = {
  // Beautiful Soup 4 ships the bs4 import package.
  bs4: "beautifulsoup4",
  // Pillow ships the PIL compatibility import package.
  PIL: "Pillow",
  // The OpenCV Python bindings import as cv2.
  cv2: "opencv-python",
  // PyYAML ships the yaml module.
  yaml: "PyYAML",
  // scikit-learn ships the sklearn package.
  sklearn: "scikit-learn",
  // python-dateutil ships the dateutil package.
  dateutil: "python-dateutil",
  // python-dotenv ships the dotenv module.
  dotenv: "python-dotenv",
  // pySerial ships the serial module.
  serial: "pyserial",
  // PyUSB ships the usb module.
  usb: "pyusb",
  // pycryptodome ships the Crypto package (PyCrypto fork).
  Crypto: "pycryptodome",
  // python-magic ships the magic module.
  magic: "python-magic",
  // attrs ships the attr package (singular).
  attr: "attrs",
  // PyJWT ships the jwt module.
  jwt: "PyJWT",
  // python-docx ships the docx module.
  docx: "python-docx",
  // python-pptx ships the pptx module.
  pptx: "python-pptx",
  // GitPython ships the git module.
  git: "GitPython",
  // psycopg2-binary is the prebuilt-wheel distribution of psycopg2.
  psycopg2: "psycopg2-binary",
  // Identity entry, kept so this table stays a verbatim port: the
  // lxml module and the lxml distribution share one name.
  lxml: "lxml",
  // wxPython ships the wx module.
  wx: "wxPython",
  // pyOpenSSL ships the OpenSSL module.
  OpenSSL: "pyOpenSSL",
  // python-jose ships the jose module.
  jose: "python-jose",
  // PySocks ships the socks module.
  socks: "PySocks",
  // PyNaCl ships the nacl module.
  nacl: "PyNaCl",
  // pyzmq ships the zmq module.
  zmq: "pyzmq",
  // bson ships inside the pymongo distribution.
  bson: "pymongo",
  // gridfs ships inside the pymongo distribution.
  gridfs: "pymongo",
  // Flask-SQLAlchemy ships the flask_sqlalchemy module.
  flask_sqlalchemy: "Flask-SQLAlchemy",
  // scikit-image ships the skimage package.
  skimage: "scikit-image",
};

/** Top-level standard library module names, from CPython 3.12.3
 *  sys.stdlib_module_names. Underscore-private names are included
 *  as the interpreter reports them; the import scan also drops any
 *  name starting with "_" on its own, so either guard suffices. */
export const PYTHON_STDLIB_MODULES: ReadonlySet<string> = new Set([
  '__future__', '_abc', '_aix_support', '_ast', '_asyncio', '_bisect',
  '_blake2', '_bz2', '_codecs', '_codecs_cn', '_codecs_hk', '_codecs_iso2022',
  '_codecs_jp', '_codecs_kr', '_codecs_tw', '_collections', '_collections_abc', '_compat_pickle',
  '_compression', '_contextvars', '_crypt', '_csv', '_ctypes', '_curses',
  '_curses_panel', '_datetime', '_dbm', '_decimal', '_elementtree', '_frozen_importlib',
  '_frozen_importlib_external', '_functools', '_gdbm', '_hashlib', '_heapq', '_imp',
  '_io', '_json', '_locale', '_lsprof', '_lzma', '_markupbase',
  '_md5', '_msi', '_multibytecodec', '_multiprocessing', '_opcode', '_operator',
  '_osx_support', '_overlapped', '_pickle', '_posixshmem', '_posixsubprocess', '_py_abc',
  '_pydatetime', '_pydecimal', '_pyio', '_pylong', '_queue', '_random',
  '_scproxy', '_sha1', '_sha2', '_sha3', '_signal', '_sitebuiltins',
  '_socket', '_sqlite3', '_sre', '_ssl', '_stat', '_statistics',
  '_string', '_strptime', '_struct', '_symtable', '_thread', '_threading_local',
  '_tkinter', '_tokenize', '_tracemalloc', '_typing', '_uuid', '_warnings',
  '_weakref', '_weakrefset', '_winapi', '_zoneinfo', 'abc', 'aifc',
  'antigravity', 'argparse', 'array', 'ast', 'asyncio', 'atexit',
  'audioop', 'base64', 'bdb', 'binascii', 'bisect', 'builtins',
  'bz2', 'cProfile', 'calendar', 'cgi', 'cgitb', 'chunk',
  'cmath', 'cmd', 'code', 'codecs', 'codeop', 'collections',
  'colorsys', 'compileall', 'concurrent', 'configparser', 'contextlib', 'contextvars',
  'copy', 'copyreg', 'crypt', 'csv', 'ctypes', 'curses',
  'dataclasses', 'datetime', 'dbm', 'decimal', 'difflib', 'dis',
  'doctest', 'email', 'encodings', 'ensurepip', 'enum', 'errno',
  'faulthandler', 'fcntl', 'filecmp', 'fileinput', 'fnmatch', 'fractions',
  'ftplib', 'functools', 'gc', 'genericpath', 'getopt', 'getpass',
  'gettext', 'glob', 'graphlib', 'grp', 'gzip', 'hashlib',
  'heapq', 'hmac', 'html', 'http', 'idlelib', 'imaplib',
  'imghdr', 'importlib', 'inspect', 'io', 'ipaddress', 'itertools',
  'json', 'keyword', 'lib2to3', 'linecache', 'locale', 'logging',
  'lzma', 'mailbox', 'mailcap', 'marshal', 'math', 'mimetypes',
  'mmap', 'modulefinder', 'msilib', 'msvcrt', 'multiprocessing', 'netrc',
  'nis', 'nntplib', 'nt', 'ntpath', 'nturl2path', 'numbers',
  'opcode', 'operator', 'optparse', 'os', 'ossaudiodev', 'pathlib',
  'pdb', 'pickle', 'pickletools', 'pipes', 'pkgutil', 'platform',
  'plistlib', 'poplib', 'posix', 'posixpath', 'pprint', 'profile',
  'pstats', 'pty', 'pwd', 'py_compile', 'pyclbr', 'pydoc',
  'pydoc_data', 'pyexpat', 'queue', 'quopri', 'random', 're',
  'readline', 'reprlib', 'resource', 'rlcompleter', 'runpy', 'sched',
  'secrets', 'select', 'selectors', 'shelve', 'shlex', 'shutil',
  'signal', 'site', 'smtplib', 'sndhdr', 'socket', 'socketserver',
  'spwd', 'sqlite3', 'sre_compile', 'sre_constants', 'sre_parse', 'ssl',
  'stat', 'statistics', 'string', 'stringprep', 'struct', 'subprocess',
  'sunau', 'symtable', 'sys', 'sysconfig', 'syslog', 'tabnanny',
  'tarfile', 'telnetlib', 'tempfile', 'termios', 'textwrap', 'this',
  'threading', 'time', 'timeit', 'tkinter', 'token', 'tokenize',
  'tomllib', 'trace', 'traceback', 'tracemalloc', 'tty', 'turtle',
  'turtledemo', 'types', 'typing', 'unicodedata', 'unittest', 'urllib',
  'uu', 'uuid', 'venv', 'warnings', 'wave', 'weakref',
  'webbrowser', 'winreg', 'winsound', 'wsgiref', 'xdrlib', 'xml',
  'xmlrpc', 'zipapp', 'zipfile', 'zipimport', 'zlib', 'zoneinfo',
]);
