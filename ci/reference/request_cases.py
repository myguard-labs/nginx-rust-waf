# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Writes cases for request.cc: a "# name" line, then
"CONF BODY METHOD URI VERSION [NAME VALUE]...", every field in hex or "-".

Usage: request_cases.py fixed
       request_cases.py random SEED COUNT
"""
import random
import sys

FORM = 'application/x-www-form-urlencoded'


def enc(text):
    data = text.encode('latin-1')
    return data.hex() if data else '-'


def case(label, target='/', headers=(), method='GET', body='', version='1.1', limit=None):
    conf = '' if limit is None else 'SecArgumentsLimit %d\n' % limit
    fields = [conf, body, method, target, version]
    for name, value in headers:
        fields += [name, value]
    print('# %s' % label)
    print(' '.join(enc(f) for f in fields))


def targets():
    listed = [
        # fragment
        '/a?b=1#c=2', '/a#?b=1', '/a%23b?c=%23', '#', '?#', '/a?#', '/a#b#c',
        # absolute form
        'http://host/p?q=1', 'http://host', 'http://host?x=1', 'http://', 'http:///p',
        'https://u:p@host:8/a/b', 'HTTP://h/x', 'http:/x', 'a:', 'a:?x=1', 'a:b',
        'host:443', '1http://x/y', 'ht+t-p.1://h/p', '//h/p?x=1', 'http://h#/a',
        'http://h/%41?%42=1',
        # no path, star, empty
        '?a=b', '*', '',
        # file name and basename
        '/', '/a/', '/a/b', 'noslash', '/a\\b', '/a%2fb', '/a%5Cb', '/%2F', '/a/..',
        '/a%00b', '/a/b.php?x=/c/d', '/a%3Fb?c=1', '/a b',
        # escapes in path and query
        '/%41%2f%zz%4?x=%41&y=%zz&z=%4&w=+&%61=%2b', '/a+b', '/%u0041?%u0041=%u0041',
        '/%25%34%31?a=%25%34%31', '/%', '/%4', '/%%41', '/%c0%af?x=%c0%af',
        # query
        '/?', '/??', '/?&&&', '/?=v&n=&m', '/?a=1&a=2&A=3', '/?a=b=c', '/?a;b=1',
        '/?a%3db=c%26d', '/?a%zz=1&%=2', '/?a%zz=%4', '/?a=%00b', '/?\xff=\xfe',
        '/?a=1&', '/?a', '/?a=%', '/?' + 'k=v&' * 40,
    ]
    for number, target in enumerate(listed):
        case('target %d' % number, target)


def methods():
    for method in ['OPTIONS', 'CONNECT', 'POST', 'get', 'X-Y', '']:
        for target in ['*', 'http://host', 'http://host?a=1', 'host:443', '/']:
            case('method %r target %s' % (method, target), target, method=method)
    for version in ['1.0', '2.0', '3.0', '']:
        case('version %r' % version, '/x?a=1', version=version)


def headers():
    listed = [
        [('X', '  v \t')], [('X', ' \t ')], [('X', '')], [('X', 'a  b')],
        [('X-A', '1'), ('x-a', '2'), ('X-A', '1')], [('Host', 'example.com:80')],
        [('', 'v')], [('', '')], [('X', '\x0bv\x0c\r\n')], [('X', 'a\x00b')],
        [('X', '\xff\xfe')], [('X Y ', 'v')], [('B', '2'), ('A', '1')],
        [('Content-Type', 'text/plain'), ('content-type', 'text/html')],
        [('Content-Type', FORM), ('Content-Type', 'text/plain')],
        [('Content-Type', 'text/plain'), ('Content-Type', 'multipart/form-data; boundary=x')],
        [('Content-Type', 'multipart/form-data; boundary=x'), ('Content-Type', FORM)],
        [('CONTENT-TYPE', FORM.upper())], [('Content-Type', '  ' + FORM + '  ')],
        [('Content-Type', 'application/json')], [('Content-Type', 'text/xml')],
        [('Content-Type', 'x ' + FORM)], [('Content-Type', 'multipart/related')],
        [('Content-Type', '')],
    ]
    for number, pairs in enumerate(listed):
        case('header %d' % number, headers=pairs)


def cookies():
    listed = [
        'a=1; b=2', 'a', 'a;b', '=x', '=', 'a=', ' a=1', 'a =1', 'a= 1 ', 'a=1 ; b=2 ',
        'a=1;  ', ';;;', '; ;', 'a=1;', 'a=1;;', 'a=1;; ', '\ta\t=\t1\t', '\x0ba=1\x0b',
        'a=b=c', 'a=1; a=2', 'a=1; A=2', 'a="x;y"', 'a=%41; b%41=1', 'a=1, b=2',
        'a=1; ;b=2', ' ;', 'a; =b', 'a=\x00b; c\x00=1', 'a=1;\r\n b=2', '  ', '',
        'a ; b ', 'a = ; b', ';a=1', '; =', 'a==', '== ', 'a=\xff', 'x;', 'x;;', 'x; ',
    ]
    for number, value in enumerate(listed):
        case('cookie %d' % number, headers=[('Cookie', value)])
    case('two cookie headers', headers=[('Cookie', 'a=1 '), ('cookie', ' b=2;'), ('COOKIE', 'c')])
    case('cookie headers with empty one', headers=[('Cookie', ''), ('Cookie', 'a')])
    case('set-cookie is not cookie', headers=[('Set-Cookie', 'a=1'), ('Cookie2', 'b=2')])


def arguments():
    form = [('Content-Type', FORM)]
    post = dict(method='POST', headers=form)
    case('body and query', '/p?a=1&b=2', body='b=3&c=%41+d', **post)
    case('body only', '/p', body='x=1&x=2&X=3', **post)
    case('body empty', '/p?a=1', **post)
    case('query without equals and body', '/?', body='k', **post)
    case('body bad escape', '/', body='a=%zz&b%=1', **post)
    case('query bad escape, body good', '/?a=%', body='b=1', **post)
    case('nul and high bytes', '/?a=%00%ff', body='b\x00=\xff%00', **post)
    case('empty names', '/?=', body='=&=1', **post)
    for count in [2, 3, 4]:
        query = '&'.join('q%d=%d' % (i, i) for i in range(count))
        case('limit 3, %d in query' % count, '/?' + query, limit=3)
        case('limit 3, %d in body' % count, body=query, limit=3, **post)
    case('limit 3, query and body', '/?a=1&b=2', body='c=3&d=4', limit=3, **post)
    case('limit 0', '/?a=1', body='b=2', limit=0, **post)
    case('limit 1 with bad escape over it', '/?a=1&b=%', limit=1)


# Pieces that meet the special paths of the parsers.
TARGET = ['/', '/', '?', '&', '=', '#', '%', '%2', '%41', '%00', '%2F', '%3f', '%23', '%zz',
          '+', ';', ':', '.', '..', '\\', '*', 'a', 'b', 'A', 'x', '1', ' ', '"', '\xff',
          'http', '://', 'host', '@', '[', ']', '-']
VALUE = ['a', 'b', 'A', '1', '=', ';', '; ', ' ', ' ', '\t', '"', ',', '%41', '%', '&', '+',
         '\x0b', '\x00', '\r', '\n', '\xff', '.', '/', '#']
NAMES = ['Host', 'X-A', 'x-a', 'Cookie', 'Cookie', 'cookie', 'User-Agent', 'Referer', '',
         'X-Long-Header-Name-For-This', 'Content-Type']
TYPES = [FORM, FORM.upper(), 'text/plain', 'multipart/form-data; boundary=b',
         'application/json', 'text/xml', FORM + '; charset=utf-8', ' ' + FORM + ' ', 'x/y']


def pieces(rng, parts, most):
    """Up to `most` pieces; one in twenty is any byte but NUL."""
    return ''.join(rng.choice(parts) if rng.randrange(20) else chr(rng.randrange(1, 256))
                   for _ in range(rng.randrange(most + 1)))


def arguments_text(rng):
    return pieces(rng, ['a', 'b', 'A', '=', '=', '&', '&', '%41', '%00', '%', '%z', '+', ';',
                        '%26', '%3d', '\xff', ' ', '"'], 24)


def target(rng):
    shape = rng.randrange(5)
    if shape == 0:
        return pieces(rng, TARGET, 16)
    if shape == 1:
        head = rng.choice(['http://', 'https://', 'a:', 'h-t.p+1://', 'http:', 'http:/'])
        return head + rng.choice(['', 'h', 'h:80', 'u@h']) + pieces(rng, TARGET, 8)
    path = '/' + pieces(rng, TARGET, 8)
    if shape == 2:
        return path
    return path + '?' + arguments_text(rng)


def randoms(seed, count):
    rng = random.Random(seed)
    for number in range(count):
        method = rng.choice(['GET', 'GET', 'POST', 'OPTIONS', 'CONNECT', 'x'])
        headers, body = [], ''
        for _ in range(rng.randrange(5)):
            name = rng.choice(NAMES)
            if name == 'Content-Type':
                headers.append((name, rng.choice(TYPES)))
            else:
                headers.append((name, pieces(rng, VALUE, 16)))
        if rng.randrange(4) == 0:
            # A body only where the form parser reads it: one Content-Type, a form.
            headers = [h for h in headers if h[0] != 'Content-Type']
            headers.insert(rng.randrange(len(headers) + 1), ('Content-Type', FORM))
            body = arguments_text(rng)
        limit = rng.randrange(6) if rng.randrange(10) == 0 else None
        case('random %d %d' % (seed, number), target(rng), headers, method, body,
             rng.choice(['1.1', '1.1', '1.0', '2.0']), limit)


if sys.argv[1:] == ['fixed']:
    targets()
    methods()
    headers()
    cookies()
    arguments()
elif len(sys.argv) == 4 and sys.argv[1] == 'random':
    randoms(int(sys.argv[2]), int(sys.argv[3]))
else:
    sys.exit('usage: request_cases.py fixed | random SEED COUNT')
