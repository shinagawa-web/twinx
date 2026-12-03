#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: "twinx explain" against
# nginx. Written by scripts/twinx-explain-t.py; do not edit by hand.
# Each case is a configuration and a request. In the server and location
# cases every server adds the header "X-S: sN" and every location returns
# "lN", so on nginx the answer to the request shows which server and location
# took it. On twinx each case runs "twinx explain" and maps the FILE:LINE it
# names to the tag on that line. The headers cases compare the "X-*" headers
# of the answer with explain's "header" lines; the uri cases compare the URI a
# recording server on port 8082 got with explain's "uri" line; the fastcgi
# cases compare the params a FastCGI responder on port 8083 got with explain's
# "fastcgi_param" lines; the if cases compare the upstream an if block proxies
# through with explain's last "if" line; the limit_except cases compare the
# upstream a limit_except block proxies through, or a 403, with explain's
# "limit_except" and "access" lines; the rewrite cases compare the upstream
# and URI a recording server got, or the status and Location or body, with
# explain's "rewrite", "return", "upstream" and "uri" lines; the file cases
# compare the file nginx serves, of those the test writes, with explain's
# "root", "alias", "index" and "file" lines. Both are
# compared with what the case expects, in each column the case gives.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use File::Path ();
use IO::Socket::INET;
use POSIX ();

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @columns = qw/server location headers uri proxy_headers fastcgi if limit_except rewrite file/;

# each: a name, the port, the Host header, the URI, the expected value of
# each column, and the http block's contents

my @files = ('h.txt', 's/inh/a.txt', 's/inh/a b.txt', 'o/own/a.txt', 'o/own/n/a.txt', 'a/b.txt', 'a/f.txt', 'c/x/y.txt', 's/ix/i2.html', 's/dx/index.html', 'd/n/b.txt');

my @cases = (
	['server: exact name', '8080', 'a.example', '/', 'GET', {server => 's1', location => 'l1'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
    }
    server { add_header X-S s2 always; # s2
        listen 127.0.0.1:%%PORT_8080%%;
        server_name *.w.example;
        location / { return 200 "l2"; # l2
        }
    }
    server { add_header X-S s3 always; # s3
        listen 127.0.0.1:%%PORT_8080%%;
        server_name www.b.* a.w.example;
        location / { return 200 "l3"; # l3
        }
    }
    server { add_header X-S s4 always; # s4
        listen 127.0.0.1:%%PORT_8080%%;
        server_name ~^r\d+\.example$;
        location / { return 200 "l4"; # l4
        }
    }
    server { add_header X-S s5 always; # s5
        listen 127.0.0.1:%%PORT_8081%%;
        server_name a.example;
        location / { return 200 "l5"; # l5
        }
    }
    server { add_header X-S s6 always; # s6
        listen 127.0.0.1:%%PORT_8081%% default_server;
        server_name other.example;
        location / { return 200 "l6"; # l6
        }
    }
END
	['server: exact name, other case', '8080', 'A.Example', '/', 'GET', {server => 's1', location => 'l1'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
    }
    server { add_header X-S s2 always; # s2
        listen 127.0.0.1:%%PORT_8080%%;
        server_name *.w.example;
        location / { return 200 "l2"; # l2
        }
    }
    server { add_header X-S s3 always; # s3
        listen 127.0.0.1:%%PORT_8080%%;
        server_name www.b.* a.w.example;
        location / { return 200 "l3"; # l3
        }
    }
    server { add_header X-S s4 always; # s4
        listen 127.0.0.1:%%PORT_8080%%;
        server_name ~^r\d+\.example$;
        location / { return 200 "l4"; # l4
        }
    }
    server { add_header X-S s5 always; # s5
        listen 127.0.0.1:%%PORT_8081%%;
        server_name a.example;
        location / { return 200 "l5"; # l5
        }
    }
    server { add_header X-S s6 always; # s6
        listen 127.0.0.1:%%PORT_8081%% default_server;
        server_name other.example;
        location / { return 200 "l6"; # l6
        }
    }
END
	['server: exact name, trailing dot', '8080', 'a.example.', '/', 'GET', {server => 's1', location => 'l1'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
    }
    server { add_header X-S s2 always; # s2
        listen 127.0.0.1:%%PORT_8080%%;
        server_name *.w.example;
        location / { return 200 "l2"; # l2
        }
    }
    server { add_header X-S s3 always; # s3
        listen 127.0.0.1:%%PORT_8080%%;
        server_name www.b.* a.w.example;
        location / { return 200 "l3"; # l3
        }
    }
    server { add_header X-S s4 always; # s4
        listen 127.0.0.1:%%PORT_8080%%;
        server_name ~^r\d+\.example$;
        location / { return 200 "l4"; # l4
        }
    }
    server { add_header X-S s5 always; # s5
        listen 127.0.0.1:%%PORT_8081%%;
        server_name a.example;
        location / { return 200 "l5"; # l5
        }
    }
    server { add_header X-S s6 always; # s6
        listen 127.0.0.1:%%PORT_8081%% default_server;
        server_name other.example;
        location / { return 200 "l6"; # l6
        }
    }
END
	['server: wildcard in front', '8080', 'x.w.example', '/', 'GET', {server => 's2', location => 'l2'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
    }
    server { add_header X-S s2 always; # s2
        listen 127.0.0.1:%%PORT_8080%%;
        server_name *.w.example;
        location / { return 200 "l2"; # l2
        }
    }
    server { add_header X-S s3 always; # s3
        listen 127.0.0.1:%%PORT_8080%%;
        server_name www.b.* a.w.example;
        location / { return 200 "l3"; # l3
        }
    }
    server { add_header X-S s4 always; # s4
        listen 127.0.0.1:%%PORT_8080%%;
        server_name ~^r\d+\.example$;
        location / { return 200 "l4"; # l4
        }
    }
    server { add_header X-S s5 always; # s5
        listen 127.0.0.1:%%PORT_8081%%;
        server_name a.example;
        location / { return 200 "l5"; # l5
        }
    }
    server { add_header X-S s6 always; # s6
        listen 127.0.0.1:%%PORT_8081%% default_server;
        server_name other.example;
        location / { return 200 "l6"; # l6
        }
    }
END
	['server: wildcard at the back', '8080', 'www.b.org', '/', 'GET', {server => 's3', location => 'l3'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
    }
    server { add_header X-S s2 always; # s2
        listen 127.0.0.1:%%PORT_8080%%;
        server_name *.w.example;
        location / { return 200 "l2"; # l2
        }
    }
    server { add_header X-S s3 always; # s3
        listen 127.0.0.1:%%PORT_8080%%;
        server_name www.b.* a.w.example;
        location / { return 200 "l3"; # l3
        }
    }
    server { add_header X-S s4 always; # s4
        listen 127.0.0.1:%%PORT_8080%%;
        server_name ~^r\d+\.example$;
        location / { return 200 "l4"; # l4
        }
    }
    server { add_header X-S s5 always; # s5
        listen 127.0.0.1:%%PORT_8081%%;
        server_name a.example;
        location / { return 200 "l5"; # l5
        }
    }
    server { add_header X-S s6 always; # s6
        listen 127.0.0.1:%%PORT_8081%% default_server;
        server_name other.example;
        location / { return 200 "l6"; # l6
        }
    }
END
	['server: exact before wildcard', '8080', 'a.w.example', '/', 'GET', {server => 's3', location => 'l3'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
    }
    server { add_header X-S s2 always; # s2
        listen 127.0.0.1:%%PORT_8080%%;
        server_name *.w.example;
        location / { return 200 "l2"; # l2
        }
    }
    server { add_header X-S s3 always; # s3
        listen 127.0.0.1:%%PORT_8080%%;
        server_name www.b.* a.w.example;
        location / { return 200 "l3"; # l3
        }
    }
    server { add_header X-S s4 always; # s4
        listen 127.0.0.1:%%PORT_8080%%;
        server_name ~^r\d+\.example$;
        location / { return 200 "l4"; # l4
        }
    }
    server { add_header X-S s5 always; # s5
        listen 127.0.0.1:%%PORT_8081%%;
        server_name a.example;
        location / { return 200 "l5"; # l5
        }
    }
    server { add_header X-S s6 always; # s6
        listen 127.0.0.1:%%PORT_8081%% default_server;
        server_name other.example;
        location / { return 200 "l6"; # l6
        }
    }
END
	['server: front wildcard before back', '8080', 'www.b.w.example', '/', 'GET', {server => 's2', location => 'l2'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
    }
    server { add_header X-S s2 always; # s2
        listen 127.0.0.1:%%PORT_8080%%;
        server_name *.w.example;
        location / { return 200 "l2"; # l2
        }
    }
    server { add_header X-S s3 always; # s3
        listen 127.0.0.1:%%PORT_8080%%;
        server_name www.b.* a.w.example;
        location / { return 200 "l3"; # l3
        }
    }
    server { add_header X-S s4 always; # s4
        listen 127.0.0.1:%%PORT_8080%%;
        server_name ~^r\d+\.example$;
        location / { return 200 "l4"; # l4
        }
    }
    server { add_header X-S s5 always; # s5
        listen 127.0.0.1:%%PORT_8081%%;
        server_name a.example;
        location / { return 200 "l5"; # l5
        }
    }
    server { add_header X-S s6 always; # s6
        listen 127.0.0.1:%%PORT_8081%% default_server;
        server_name other.example;
        location / { return 200 "l6"; # l6
        }
    }
END
	['server: regex', '8080', 'r12.example', '/', 'GET', {server => 's4', location => 'l4'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
    }
    server { add_header X-S s2 always; # s2
        listen 127.0.0.1:%%PORT_8080%%;
        server_name *.w.example;
        location / { return 200 "l2"; # l2
        }
    }
    server { add_header X-S s3 always; # s3
        listen 127.0.0.1:%%PORT_8080%%;
        server_name www.b.* a.w.example;
        location / { return 200 "l3"; # l3
        }
    }
    server { add_header X-S s4 always; # s4
        listen 127.0.0.1:%%PORT_8080%%;
        server_name ~^r\d+\.example$;
        location / { return 200 "l4"; # l4
        }
    }
    server { add_header X-S s5 always; # s5
        listen 127.0.0.1:%%PORT_8081%%;
        server_name a.example;
        location / { return 200 "l5"; # l5
        }
    }
    server { add_header X-S s6 always; # s6
        listen 127.0.0.1:%%PORT_8081%% default_server;
        server_name other.example;
        location / { return 200 "l6"; # l6
        }
    }
END
	['server: no match, first is default', '8080', 'none.example', '/', 'GET', {server => 's1', location => 'l1'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
    }
    server { add_header X-S s2 always; # s2
        listen 127.0.0.1:%%PORT_8080%%;
        server_name *.w.example;
        location / { return 200 "l2"; # l2
        }
    }
    server { add_header X-S s3 always; # s3
        listen 127.0.0.1:%%PORT_8080%%;
        server_name www.b.* a.w.example;
        location / { return 200 "l3"; # l3
        }
    }
    server { add_header X-S s4 always; # s4
        listen 127.0.0.1:%%PORT_8080%%;
        server_name ~^r\d+\.example$;
        location / { return 200 "l4"; # l4
        }
    }
    server { add_header X-S s5 always; # s5
        listen 127.0.0.1:%%PORT_8081%%;
        server_name a.example;
        location / { return 200 "l5"; # l5
        }
    }
    server { add_header X-S s6 always; # s6
        listen 127.0.0.1:%%PORT_8081%% default_server;
        server_name other.example;
        location / { return 200 "l6"; # l6
        }
    }
END
	['server: port', '8081', 'a.example', '/', 'GET', {server => 's5', location => 'l5'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
    }
    server { add_header X-S s2 always; # s2
        listen 127.0.0.1:%%PORT_8080%%;
        server_name *.w.example;
        location / { return 200 "l2"; # l2
        }
    }
    server { add_header X-S s3 always; # s3
        listen 127.0.0.1:%%PORT_8080%%;
        server_name www.b.* a.w.example;
        location / { return 200 "l3"; # l3
        }
    }
    server { add_header X-S s4 always; # s4
        listen 127.0.0.1:%%PORT_8080%%;
        server_name ~^r\d+\.example$;
        location / { return 200 "l4"; # l4
        }
    }
    server { add_header X-S s5 always; # s5
        listen 127.0.0.1:%%PORT_8081%%;
        server_name a.example;
        location / { return 200 "l5"; # l5
        }
    }
    server { add_header X-S s6 always; # s6
        listen 127.0.0.1:%%PORT_8081%% default_server;
        server_name other.example;
        location / { return 200 "l6"; # l6
        }
    }
END
	['server: no match, default_server', '8081', 'r12.example', '/', 'GET', {server => 's6', location => 'l6'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
    }
    server { add_header X-S s2 always; # s2
        listen 127.0.0.1:%%PORT_8080%%;
        server_name *.w.example;
        location / { return 200 "l2"; # l2
        }
    }
    server { add_header X-S s3 always; # s3
        listen 127.0.0.1:%%PORT_8080%%;
        server_name www.b.* a.w.example;
        location / { return 200 "l3"; # l3
        }
    }
    server { add_header X-S s4 always; # s4
        listen 127.0.0.1:%%PORT_8080%%;
        server_name ~^r\d+\.example$;
        location / { return 200 "l4"; # l4
        }
    }
    server { add_header X-S s5 always; # s5
        listen 127.0.0.1:%%PORT_8081%%;
        server_name a.example;
        location / { return 200 "l5"; # l5
        }
    }
    server { add_header X-S s6 always; # s6
        listen 127.0.0.1:%%PORT_8081%% default_server;
        server_name other.example;
        location / { return 200 "l6"; # l6
        }
    }
END
	['location: prefix /', '8080', 'a.example', '/a', 'GET', {server => 's1', location => 'l1'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
        location = /x { return 200 "l2"; # l2
        }
        location /p/ { return 200 "l3"; # l3
        }
        location /p/q/ { return 200 "l4"; # l4
        }
        location ^~ /n/ { return 200 "l5"; # l5
        }
        location ~ \.txt$ { return 200 "l6"; # l6
        }
        location ~* \.TXT$ { return 200 "l7"; # l7
        }
        location /o/ { return 200 "l8"; # l8
            location ~ \.php$ { return 200 "l9"; # l9
            }
        }
    }
END
	['location: exact', '8080', 'a.example', '/x', 'GET', {server => 's1', location => 'l2'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
        location = /x { return 200 "l2"; # l2
        }
        location /p/ { return 200 "l3"; # l3
        }
        location /p/q/ { return 200 "l4"; # l4
        }
        location ^~ /n/ { return 200 "l5"; # l5
        }
        location ~ \.txt$ { return 200 "l6"; # l6
        }
        location ~* \.TXT$ { return 200 "l7"; # l7
        }
        location /o/ { return 200 "l8"; # l8
            location ~ \.php$ { return 200 "l9"; # l9
            }
        }
    }
END
	['location: exact, not longer', '8080', 'a.example', '/x/', 'GET', {server => 's1', location => 'l1'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
        location = /x { return 200 "l2"; # l2
        }
        location /p/ { return 200 "l3"; # l3
        }
        location /p/q/ { return 200 "l4"; # l4
        }
        location ^~ /n/ { return 200 "l5"; # l5
        }
        location ~ \.txt$ { return 200 "l6"; # l6
        }
        location ~* \.TXT$ { return 200 "l7"; # l7
        }
        location /o/ { return 200 "l8"; # l8
            location ~ \.php$ { return 200 "l9"; # l9
            }
        }
    }
END
	['location: longest prefix', '8080', 'a.example', '/p/a', 'GET', {server => 's1', location => 'l3'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
        location = /x { return 200 "l2"; # l2
        }
        location /p/ { return 200 "l3"; # l3
        }
        location /p/q/ { return 200 "l4"; # l4
        }
        location ^~ /n/ { return 200 "l5"; # l5
        }
        location ~ \.txt$ { return 200 "l6"; # l6
        }
        location ~* \.TXT$ { return 200 "l7"; # l7
        }
        location /o/ { return 200 "l8"; # l8
            location ~ \.php$ { return 200 "l9"; # l9
            }
        }
    }
END
	['location: longest prefix, deeper', '8080', 'a.example', '/p/q/a', 'GET', {server => 's1', location => 'l4'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
        location = /x { return 200 "l2"; # l2
        }
        location /p/ { return 200 "l3"; # l3
        }
        location /p/q/ { return 200 "l4"; # l4
        }
        location ^~ /n/ { return 200 "l5"; # l5
        }
        location ~ \.txt$ { return 200 "l6"; # l6
        }
        location ~* \.TXT$ { return 200 "l7"; # l7
        }
        location /o/ { return 200 "l8"; # l8
            location ~ \.php$ { return 200 "l9"; # l9
            }
        }
    }
END
	['location: ^~ stops regexes', '8080', 'a.example', '/n/a.txt', 'GET', {server => 's1', location => 'l5'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
        location = /x { return 200 "l2"; # l2
        }
        location /p/ { return 200 "l3"; # l3
        }
        location /p/q/ { return 200 "l4"; # l4
        }
        location ^~ /n/ { return 200 "l5"; # l5
        }
        location ~ \.txt$ { return 200 "l6"; # l6
        }
        location ~* \.TXT$ { return 200 "l7"; # l7
        }
        location /o/ { return 200 "l8"; # l8
            location ~ \.php$ { return 200 "l9"; # l9
            }
        }
    }
END
	['location: regex before prefix', '8080', 'a.example', '/p/a.txt', 'GET', {server => 's1', location => 'l6'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
        location = /x { return 200 "l2"; # l2
        }
        location /p/ { return 200 "l3"; # l3
        }
        location /p/q/ { return 200 "l4"; # l4
        }
        location ^~ /n/ { return 200 "l5"; # l5
        }
        location ~ \.txt$ { return 200 "l6"; # l6
        }
        location ~* \.TXT$ { return 200 "l7"; # l7
        }
        location /o/ { return 200 "l8"; # l8
            location ~ \.php$ { return 200 "l9"; # l9
            }
        }
    }
END
	['location: first matching regex', '8080', 'a.example', '/p/a.TXT', 'GET', {server => 's1', location => 'l7'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
        location = /x { return 200 "l2"; # l2
        }
        location /p/ { return 200 "l3"; # l3
        }
        location /p/q/ { return 200 "l4"; # l4
        }
        location ^~ /n/ { return 200 "l5"; # l5
        }
        location ~ \.txt$ { return 200 "l6"; # l6
        }
        location ~* \.TXT$ { return 200 "l7"; # l7
        }
        location /o/ { return 200 "l8"; # l8
            location ~ \.php$ { return 200 "l9"; # l9
            }
        }
    }
END
	['location: nested regex', '8080', 'a.example', '/o/a.php', 'GET', {server => 's1', location => 'l9'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
        location = /x { return 200 "l2"; # l2
        }
        location /p/ { return 200 "l3"; # l3
        }
        location /p/q/ { return 200 "l4"; # l4
        }
        location ^~ /n/ { return 200 "l5"; # l5
        }
        location ~ \.txt$ { return 200 "l6"; # l6
        }
        location ~* \.TXT$ { return 200 "l7"; # l7
        }
        location /o/ { return 200 "l8"; # l8
            location ~ \.php$ { return 200 "l9"; # l9
            }
        }
    }
END
	['location: nested, outer prefix', '8080', 'a.example', '/o/a', 'GET', {server => 's1', location => 'l8'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
        location = /x { return 200 "l2"; # l2
        }
        location /p/ { return 200 "l3"; # l3
        }
        location /p/q/ { return 200 "l4"; # l4
        }
        location ^~ /n/ { return 200 "l5"; # l5
        }
        location ~ \.txt$ { return 200 "l6"; # l6
        }
        location ~* \.TXT$ { return 200 "l7"; # l7
        }
        location /o/ { return 200 "l8"; # l8
            location ~ \.php$ { return 200 "l9"; # l9
            }
        }
    }
END
	['location: nested regex, outside', '8080', 'a.example', '/y/a.php', 'GET', {server => 's1', location => 'l1'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
        location = /x { return 200 "l2"; # l2
        }
        location /p/ { return 200 "l3"; # l3
        }
        location /p/q/ { return 200 "l4"; # l4
        }
        location ^~ /n/ { return 200 "l5"; # l5
        }
        location ~ \.txt$ { return 200 "l6"; # l6
        }
        location ~* \.TXT$ { return 200 "l7"; # l7
        }
        location /o/ { return 200 "l8"; # l8
            location ~ \.php$ { return 200 "l9"; # l9
            }
        }
    }
END
	['location: normalized URI', '8080', 'a.example', '/%70/./q//a', 'GET', {server => 's1', location => 'l4'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
        location = /x { return 200 "l2"; # l2
        }
        location /p/ { return 200 "l3"; # l3
        }
        location /p/q/ { return 200 "l4"; # l4
        }
        location ^~ /n/ { return 200 "l5"; # l5
        }
        location ~ \.txt$ { return 200 "l6"; # l6
        }
        location ~* \.TXT$ { return 200 "l7"; # l7
        }
        location /o/ { return 200 "l8"; # l8
            location ~ \.php$ { return 200 "l9"; # l9
            }
        }
    }
END
	['location: normalized dot-dot', '8080', 'a.example', '/p/../x', 'GET', {server => 's1', location => 'l2'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / { return 200 "l1"; # l1
        }
        location = /x { return 200 "l2"; # l2
        }
        location /p/ { return 200 "l3"; # l3
        }
        location /p/q/ { return 200 "l4"; # l4
        }
        location ^~ /n/ { return 200 "l5"; # l5
        }
        location ~ \.txt$ { return 200 "l6"; # l6
        }
        location ~* \.TXT$ { return 200 "l7"; # l7
        }
        location /o/ { return 200 "l8"; # l8
            location ~ \.php$ { return 200 "l9"; # l9
            }
        }
    }
END
	['location: none', '8080', 'a.example', '/y', 'GET', {server => 's1', location => 'none'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location = /x { return 200 "l1"; # l1
        }
    }
END
	['headers: from http', '8080', 'a.example', '/', 'GET', {headers => 'X-H: http'},
		<<'END'],
    add_header X-H http;
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /always/ {
            add_header X-A a always;
            add_header X-B b;
            return 200 "ok";
        }
        location /var/ {
            add_header X-Host $host;
            add_header X-Uri $uri;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
        location /if/ {
            add_header X-L loc;
            if ($arg_a) {
                add_header X-I if always;
                add_header X-J j;
            }
            return 200 "ok";
        }
        location /ifset/ {
            add_header X-L loc;
            if ($arg_a) {
                set $x 1;
            }
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        add_header X-S b;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name c.example;
        add_header_inherit merge;
        add_header X-S c;
        location / {
            add_header_inherit merge;
            add_header X-L c;
            return 200 "ok";
        }
        location /off/ {
            add_header_inherit off;
            return 200 "ok";
        }
    }
END
	['headers: location\'s own drop http\'s', '8080', 'a.example', '/own/', 'GET', {headers => 'X-L: own'},
		<<'END'],
    add_header X-H http;
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /always/ {
            add_header X-A a always;
            add_header X-B b;
            return 200 "ok";
        }
        location /var/ {
            add_header X-Host $host;
            add_header X-Uri $uri;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
        location /if/ {
            add_header X-L loc;
            if ($arg_a) {
                add_header X-I if always;
                add_header X-J j;
            }
            return 200 "ok";
        }
        location /ifset/ {
            add_header X-L loc;
            if ($arg_a) {
                set $x 1;
            }
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        add_header X-S b;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name c.example;
        add_header_inherit merge;
        add_header X-S c;
        location / {
            add_header_inherit merge;
            add_header X-L c;
            return 200 "ok";
        }
        location /off/ {
            add_header_inherit off;
            return 200 "ok";
        }
    }
END
	['headers: always and not', '8080', 'a.example', '/always/', 'GET', {headers => 'X-A: a; X-B: b'},
		<<'END'],
    add_header X-H http;
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /always/ {
            add_header X-A a always;
            add_header X-B b;
            return 200 "ok";
        }
        location /var/ {
            add_header X-Host $host;
            add_header X-Uri $uri;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
        location /if/ {
            add_header X-L loc;
            if ($arg_a) {
                add_header X-I if always;
                add_header X-J j;
            }
            return 200 "ok";
        }
        location /ifset/ {
            add_header X-L loc;
            if ($arg_a) {
                set $x 1;
            }
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        add_header X-S b;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name c.example;
        add_header_inherit merge;
        add_header X-S c;
        location / {
            add_header_inherit merge;
            add_header X-L c;
            return 200 "ok";
        }
        location /off/ {
            add_header_inherit off;
            return 200 "ok";
        }
    }
END
	['headers: variables', '8080', 'a.example', '/var/a', 'GET', {headers => 'X-Host: a.example; X-Uri: /var/a'},
		<<'END'],
    add_header X-H http;
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /always/ {
            add_header X-A a always;
            add_header X-B b;
            return 200 "ok";
        }
        location /var/ {
            add_header X-Host $host;
            add_header X-Uri $uri;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
        location /if/ {
            add_header X-L loc;
            if ($arg_a) {
                add_header X-I if always;
                add_header X-J j;
            }
            return 200 "ok";
        }
        location /ifset/ {
            add_header X-L loc;
            if ($arg_a) {
                set $x 1;
            }
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        add_header X-S b;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name c.example;
        add_header_inherit merge;
        add_header X-S c;
        location / {
            add_header_inherit merge;
            add_header X-L c;
            return 200 "ok";
        }
        location /off/ {
            add_header_inherit off;
            return 200 "ok";
        }
    }
END
	['headers: merge with http', '8080', 'a.example', '/merge/', 'GET', {headers => 'X-H: http; X-L: merged'},
		<<'END'],
    add_header X-H http;
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /always/ {
            add_header X-A a always;
            add_header X-B b;
            return 200 "ok";
        }
        location /var/ {
            add_header X-Host $host;
            add_header X-Uri $uri;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
        location /if/ {
            add_header X-L loc;
            if ($arg_a) {
                add_header X-I if always;
                add_header X-J j;
            }
            return 200 "ok";
        }
        location /ifset/ {
            add_header X-L loc;
            if ($arg_a) {
                set $x 1;
            }
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        add_header X-S b;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name c.example;
        add_header_inherit merge;
        add_header X-S c;
        location / {
            add_header_inherit merge;
            add_header X-L c;
            return 200 "ok";
        }
        location /off/ {
            add_header_inherit off;
            return 200 "ok";
        }
    }
END
	['headers: server\'s own drop http\'s', '8080', 'b.example', '/', 'GET', {headers => 'X-S: b'},
		<<'END'],
    add_header X-H http;
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /always/ {
            add_header X-A a always;
            add_header X-B b;
            return 200 "ok";
        }
        location /var/ {
            add_header X-Host $host;
            add_header X-Uri $uri;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
        location /if/ {
            add_header X-L loc;
            if ($arg_a) {
                add_header X-I if always;
                add_header X-J j;
            }
            return 200 "ok";
        }
        location /ifset/ {
            add_header X-L loc;
            if ($arg_a) {
                set $x 1;
            }
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        add_header X-S b;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name c.example;
        add_header_inherit merge;
        add_header X-S c;
        location / {
            add_header_inherit merge;
            add_header X-L c;
            return 200 "ok";
        }
        location /off/ {
            add_header_inherit off;
            return 200 "ok";
        }
    }
END
	['headers: location\'s own drop server\'s', '8080', 'b.example', '/own/', 'GET', {headers => 'X-L: own'},
		<<'END'],
    add_header X-H http;
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /always/ {
            add_header X-A a always;
            add_header X-B b;
            return 200 "ok";
        }
        location /var/ {
            add_header X-Host $host;
            add_header X-Uri $uri;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
        location /if/ {
            add_header X-L loc;
            if ($arg_a) {
                add_header X-I if always;
                add_header X-J j;
            }
            return 200 "ok";
        }
        location /ifset/ {
            add_header X-L loc;
            if ($arg_a) {
                set $x 1;
            }
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        add_header X-S b;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name c.example;
        add_header_inherit merge;
        add_header X-S c;
        location / {
            add_header_inherit merge;
            add_header X-L c;
            return 200 "ok";
        }
        location /off/ {
            add_header_inherit off;
            return 200 "ok";
        }
    }
END
	['headers: merge with server', '8080', 'b.example', '/merge/', 'GET', {headers => 'X-L: merged; X-S: b'},
		<<'END'],
    add_header X-H http;
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /always/ {
            add_header X-A a always;
            add_header X-B b;
            return 200 "ok";
        }
        location /var/ {
            add_header X-Host $host;
            add_header X-Uri $uri;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
        location /if/ {
            add_header X-L loc;
            if ($arg_a) {
                add_header X-I if always;
                add_header X-J j;
            }
            return 200 "ok";
        }
        location /ifset/ {
            add_header X-L loc;
            if ($arg_a) {
                set $x 1;
            }
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        add_header X-S b;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name c.example;
        add_header_inherit merge;
        add_header X-S c;
        location / {
            add_header_inherit merge;
            add_header X-L c;
            return 200 "ok";
        }
        location /off/ {
            add_header_inherit off;
            return 200 "ok";
        }
    }
END
	['headers: merge at server and location', '8080', 'c.example', '/', 'GET', {headers => 'X-H: http; X-L: c; X-S: c'},
		<<'END'],
    add_header X-H http;
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /always/ {
            add_header X-A a always;
            add_header X-B b;
            return 200 "ok";
        }
        location /var/ {
            add_header X-Host $host;
            add_header X-Uri $uri;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
        location /if/ {
            add_header X-L loc;
            if ($arg_a) {
                add_header X-I if always;
                add_header X-J j;
            }
            return 200 "ok";
        }
        location /ifset/ {
            add_header X-L loc;
            if ($arg_a) {
                set $x 1;
            }
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        add_header X-S b;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name c.example;
        add_header_inherit merge;
        add_header X-S c;
        location / {
            add_header_inherit merge;
            add_header X-L c;
            return 200 "ok";
        }
        location /off/ {
            add_header_inherit off;
            return 200 "ok";
        }
    }
END
	['headers: inherit off', '8080', 'c.example', '/off/', 'GET', {headers => ''},
		<<'END'],
    add_header X-H http;
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /always/ {
            add_header X-A a always;
            add_header X-B b;
            return 200 "ok";
        }
        location /var/ {
            add_header X-Host $host;
            add_header X-Uri $uri;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
        location /if/ {
            add_header X-L loc;
            if ($arg_a) {
                add_header X-I if always;
                add_header X-J j;
            }
            return 200 "ok";
        }
        location /ifset/ {
            add_header X-L loc;
            if ($arg_a) {
                set $x 1;
            }
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        add_header X-S b;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name c.example;
        add_header_inherit merge;
        add_header X-S c;
        location / {
            add_header_inherit merge;
            add_header X-L c;
            return 200 "ok";
        }
        location /off/ {
            add_header_inherit off;
            return 200 "ok";
        }
    }
END
	['headers: inside if, it holds', '8080', 'a.example', '/if/?a=1', 'GET', {headers => 'X-I: if; X-J: j'},
		<<'END'],
    add_header X-H http;
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /always/ {
            add_header X-A a always;
            add_header X-B b;
            return 200 "ok";
        }
        location /var/ {
            add_header X-Host $host;
            add_header X-Uri $uri;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
        location /if/ {
            add_header X-L loc;
            if ($arg_a) {
                add_header X-I if always;
                add_header X-J j;
            }
            return 200 "ok";
        }
        location /ifset/ {
            add_header X-L loc;
            if ($arg_a) {
                set $x 1;
            }
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        add_header X-S b;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name c.example;
        add_header_inherit merge;
        add_header X-S c;
        location / {
            add_header_inherit merge;
            add_header X-L c;
            return 200 "ok";
        }
        location /off/ {
            add_header_inherit off;
            return 200 "ok";
        }
    }
END
	['headers: inside if, it does not hold', '8080', 'a.example', '/if/', 'GET', {headers => 'X-L: loc'},
		<<'END'],
    add_header X-H http;
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /always/ {
            add_header X-A a always;
            add_header X-B b;
            return 200 "ok";
        }
        location /var/ {
            add_header X-Host $host;
            add_header X-Uri $uri;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
        location /if/ {
            add_header X-L loc;
            if ($arg_a) {
                add_header X-I if always;
                add_header X-J j;
            }
            return 200 "ok";
        }
        location /ifset/ {
            add_header X-L loc;
            if ($arg_a) {
                set $x 1;
            }
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        add_header X-S b;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name c.example;
        add_header_inherit merge;
        add_header X-S c;
        location / {
            add_header_inherit merge;
            add_header X-L c;
            return 200 "ok";
        }
        location /off/ {
            add_header_inherit off;
            return 200 "ok";
        }
    }
END
	['headers: if without add_header, it holds', '8080', 'a.example', '/ifset/?a=1', 'GET', {headers => 'X-L: loc'},
		<<'END'],
    add_header X-H http;
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /always/ {
            add_header X-A a always;
            add_header X-B b;
            return 200 "ok";
        }
        location /var/ {
            add_header X-Host $host;
            add_header X-Uri $uri;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
        location /if/ {
            add_header X-L loc;
            if ($arg_a) {
                add_header X-I if always;
                add_header X-J j;
            }
            return 200 "ok";
        }
        location /ifset/ {
            add_header X-L loc;
            if ($arg_a) {
                set $x 1;
            }
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        add_header X-S b;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name c.example;
        add_header_inherit merge;
        add_header X-S c;
        location / {
            add_header_inherit merge;
            add_header X-L c;
            return 200 "ok";
        }
        location /off/ {
            add_header_inherit off;
            return 200 "ok";
        }
    }
END
	['headers: if without add_header, it does not hold', '8080', 'a.example', '/ifset/', 'GET', {headers => 'X-L: loc'},
		<<'END'],
    add_header X-H http;
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /always/ {
            add_header X-A a always;
            add_header X-B b;
            return 200 "ok";
        }
        location /var/ {
            add_header X-Host $host;
            add_header X-Uri $uri;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
        location /if/ {
            add_header X-L loc;
            if ($arg_a) {
                add_header X-I if always;
                add_header X-J j;
            }
            return 200 "ok";
        }
        location /ifset/ {
            add_header X-L loc;
            if ($arg_a) {
                set $x 1;
            }
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        add_header X-S b;
        location / {
            return 200 "ok";
        }
        location /own/ {
            add_header X-L own;
            return 200 "ok";
        }
        location /merge/ {
            add_header_inherit merge;
            add_header X-L merged;
            return 200 "ok";
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name c.example;
        add_header_inherit merge;
        add_header X-S c;
        location / {
            add_header_inherit merge;
            add_header X-L c;
            return 200 "ok";
        }
        location /off/ {
            add_header_inherit off;
            return 200 "ok";
        }
    }
END
	['uri: no URI part', '8080', 'a.example', '/np/a', 'GET', {uri => '/np/a'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /np/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /api/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v1/;
        }
        location /bare/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v2;
        }
        location /api {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/x;
        }
        location /var/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/w$uri;
        }
        location /arg/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/a/$arg_p;
        }
        location ~ ^/re/(.*)$ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/cap/$1;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "$request_uri";
        }
    }
END
	['uri: no URI part, not normalized', '8080', 'a.example', '/np/./a//b', 'GET', {uri => '/np/./a//b'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /np/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /api/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v1/;
        }
        location /bare/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v2;
        }
        location /api {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/x;
        }
        location /var/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/w$uri;
        }
        location /arg/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/a/$arg_p;
        }
        location ~ ^/re/(.*)$ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/cap/$1;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "$request_uri";
        }
    }
END
	['uri: URI part with trailing slash', '8080', 'a.example', '/api/x/y', 'GET', {uri => '/v1/x/y'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /np/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /api/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v1/;
        }
        location /bare/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v2;
        }
        location /api {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/x;
        }
        location /var/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/w$uri;
        }
        location /arg/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/a/$arg_p;
        }
        location ~ ^/re/(.*)$ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/cap/$1;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "$request_uri";
        }
    }
END
	['uri: URI part without trailing slash', '8080', 'a.example', '/bare/x', 'GET', {uri => '/v2x'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /np/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /api/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v1/;
        }
        location /bare/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v2;
        }
        location /api {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/x;
        }
        location /var/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/w$uri;
        }
        location /arg/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/a/$arg_p;
        }
        location ~ ^/re/(.*)$ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/cap/$1;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "$request_uri";
        }
    }
END
	['uri: /apix against location /api', '8080', 'a.example', '/apix', 'GET', {uri => '/xx'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /np/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /api/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v1/;
        }
        location /bare/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v2;
        }
        location /api {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/x;
        }
        location /var/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/w$uri;
        }
        location /arg/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/a/$arg_p;
        }
        location ~ ^/re/(.*)$ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/cap/$1;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "$request_uri";
        }
    }
END
	['uri: query string', '8080', 'a.example', '/api/x?q=1&r=2', 'GET', {uri => '/v1/x?q=1&r=2'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /np/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /api/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v1/;
        }
        location /bare/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v2;
        }
        location /api {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/x;
        }
        location /var/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/w$uri;
        }
        location /arg/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/a/$arg_p;
        }
        location ~ ^/re/(.*)$ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/cap/$1;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "$request_uri";
        }
    }
END
	['uri: no URI part, query string', '8080', 'a.example', '/np/a?q=1', 'GET', {uri => '/np/a?q=1'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /np/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /api/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v1/;
        }
        location /bare/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v2;
        }
        location /api {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/x;
        }
        location /var/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/w$uri;
        }
        location /arg/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/a/$arg_p;
        }
        location ~ ^/re/(.*)$ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/cap/$1;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "$request_uri";
        }
    }
END
	['uri: variable', '8080', 'a.example', '/var/a', 'GET', {uri => '/w/var/a'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /np/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /api/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v1/;
        }
        location /bare/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v2;
        }
        location /api {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/x;
        }
        location /var/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/w$uri;
        }
        location /arg/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/a/$arg_p;
        }
        location ~ ^/re/(.*)$ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/cap/$1;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "$request_uri";
        }
    }
END
	['uri: argument variable', '8080', 'a.example', '/arg/?p=z', 'GET', {uri => '/a/z'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /np/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /api/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v1/;
        }
        location /bare/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v2;
        }
        location /api {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/x;
        }
        location /var/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/w$uri;
        }
        location /arg/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/a/$arg_p;
        }
        location ~ ^/re/(.*)$ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/cap/$1;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "$request_uri";
        }
    }
END
	['uri: regex capture', '8080', 'a.example', '/re/a/b', 'GET', {uri => '/cap/a/b'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /np/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /api/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v1/;
        }
        location /bare/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/v2;
        }
        location /api {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/x;
        }
        location /var/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/w$uri;
        }
        location /arg/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/a/$arg_p;
        }
        location ~ ^/re/(.*)$ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%/cap/$1;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "$request_uri";
        }
    }
END
	['fastcgi: SCRIPT_FILENAME, location\'s own drop server\'s', '8080', 'a.example', '/own/a.php?x=1', 'GET', {fastcgi => 'QUERY_STRING=x=1|REQUEST_METHOD=GET|SCRIPT_FILENAME=/srv/www/own/a.php'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root /srv/www;
        fastcgi_param X_SERVER server;
        location /own/ {
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_param QUERY_STRING $query_string;
            fastcgi_param REQUEST_METHOD $request_method;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /inherit/ {
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /index/ {
            fastcgi_index index.php;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location ~ ^/split/.+\.php(/|$) {
            fastcgi_split_path_info ^(.+\.php)(/.*)$;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param PATH_INFO $fastcgi_path_info;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /empty/ {
            fastcgi_param CONTENT_TYPE $content_type if_not_empty;
            fastcgi_param CONTENT_LENGTH $content_length;
            fastcgi_param SERVER_NAME $server_name;
            fastcgi_param SERVER_PORT $server_port;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /alias/ {
            alias /srv/other/;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            fastcgi_param X $x;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
    }
END
	['fastcgi: from the server', '8080', 'a.example', '/inherit/a', 'GET', {fastcgi => 'X_SERVER=server'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root /srv/www;
        fastcgi_param X_SERVER server;
        location /own/ {
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_param QUERY_STRING $query_string;
            fastcgi_param REQUEST_METHOD $request_method;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /inherit/ {
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /index/ {
            fastcgi_index index.php;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location ~ ^/split/.+\.php(/|$) {
            fastcgi_split_path_info ^(.+\.php)(/.*)$;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param PATH_INFO $fastcgi_path_info;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /empty/ {
            fastcgi_param CONTENT_TYPE $content_type if_not_empty;
            fastcgi_param CONTENT_LENGTH $content_length;
            fastcgi_param SERVER_NAME $server_name;
            fastcgi_param SERVER_PORT $server_port;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /alias/ {
            alias /srv/other/;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            fastcgi_param X $x;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
    }
END
	['fastcgi: fastcgi_index', '8080', 'a.example', '/index/d/', 'GET', {fastcgi => 'REQUEST_URI=/index/d/|SCRIPT_NAME=/index/d/index.php'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root /srv/www;
        fastcgi_param X_SERVER server;
        location /own/ {
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_param QUERY_STRING $query_string;
            fastcgi_param REQUEST_METHOD $request_method;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /inherit/ {
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /index/ {
            fastcgi_index index.php;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location ~ ^/split/.+\.php(/|$) {
            fastcgi_split_path_info ^(.+\.php)(/.*)$;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param PATH_INFO $fastcgi_path_info;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /empty/ {
            fastcgi_param CONTENT_TYPE $content_type if_not_empty;
            fastcgi_param CONTENT_LENGTH $content_length;
            fastcgi_param SERVER_NAME $server_name;
            fastcgi_param SERVER_PORT $server_port;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /alias/ {
            alias /srv/other/;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            fastcgi_param X $x;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
    }
END
	['fastcgi: fastcgi_split_path_info', '8080', 'a.example', '/split/a.php/b/c', 'GET', {fastcgi => 'PATH_INFO=/b/c|SCRIPT_NAME=/split/a.php'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root /srv/www;
        fastcgi_param X_SERVER server;
        location /own/ {
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_param QUERY_STRING $query_string;
            fastcgi_param REQUEST_METHOD $request_method;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /inherit/ {
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /index/ {
            fastcgi_index index.php;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location ~ ^/split/.+\.php(/|$) {
            fastcgi_split_path_info ^(.+\.php)(/.*)$;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param PATH_INFO $fastcgi_path_info;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /empty/ {
            fastcgi_param CONTENT_TYPE $content_type if_not_empty;
            fastcgi_param CONTENT_LENGTH $content_length;
            fastcgi_param SERVER_NAME $server_name;
            fastcgi_param SERVER_PORT $server_port;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /alias/ {
            alias /srv/other/;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            fastcgi_param X $x;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
    }
END
	['fastcgi: if_not_empty, empty values', '8080', 'a.example', '/empty/', 'GET', {fastcgi => 'CONTENT_LENGTH=|SERVER_NAME=a.example|SERVER_PORT=%%PORT_8080%%'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root /srv/www;
        fastcgi_param X_SERVER server;
        location /own/ {
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_param QUERY_STRING $query_string;
            fastcgi_param REQUEST_METHOD $request_method;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /inherit/ {
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /index/ {
            fastcgi_index index.php;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location ~ ^/split/.+\.php(/|$) {
            fastcgi_split_path_info ^(.+\.php)(/.*)$;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param PATH_INFO $fastcgi_path_info;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /empty/ {
            fastcgi_param CONTENT_TYPE $content_type if_not_empty;
            fastcgi_param CONTENT_LENGTH $content_length;
            fastcgi_param SERVER_NAME $server_name;
            fastcgi_param SERVER_PORT $server_port;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /alias/ {
            alias /srv/other/;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            fastcgi_param X $x;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
    }
END
	['fastcgi: alias as $document_root', '8080', 'a.example', '/alias/a.php', 'GET', {fastcgi => 'SCRIPT_FILENAME=/srv/other//alias/a.php'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root /srv/www;
        fastcgi_param X_SERVER server;
        location /own/ {
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_param QUERY_STRING $query_string;
            fastcgi_param REQUEST_METHOD $request_method;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /inherit/ {
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /index/ {
            fastcgi_index index.php;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location ~ ^/split/.+\.php(/|$) {
            fastcgi_split_path_info ^(.+\.php)(/.*)$;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param PATH_INFO $fastcgi_path_info;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /empty/ {
            fastcgi_param CONTENT_TYPE $content_type if_not_empty;
            fastcgi_param CONTENT_LENGTH $content_length;
            fastcgi_param SERVER_NAME $server_name;
            fastcgi_param SERVER_PORT $server_port;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /alias/ {
            alias /srv/other/;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            fastcgi_param X $x;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
    }
END
	['fastcgi: $uri after rewrite ... break', '8080', 'a.example', '/rw/a.php?q=1', 'GET', {fastcgi => 'REQUEST_URI=/rw/a.php?q=1|SCRIPT_NAME=/new/a.php'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root /srv/www;
        fastcgi_param X_SERVER server;
        location /own/ {
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_param QUERY_STRING $query_string;
            fastcgi_param REQUEST_METHOD $request_method;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /inherit/ {
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /index/ {
            fastcgi_index index.php;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location ~ ^/split/.+\.php(/|$) {
            fastcgi_split_path_info ^(.+\.php)(/.*)$;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param PATH_INFO $fastcgi_path_info;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /empty/ {
            fastcgi_param CONTENT_TYPE $content_type if_not_empty;
            fastcgi_param CONTENT_LENGTH $content_length;
            fastcgi_param SERVER_NAME $server_name;
            fastcgi_param SERVER_PORT $server_port;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /alias/ {
            alias /srv/other/;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            fastcgi_param X $x;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
    }
END
	['fastcgi: a variable set by set', '8080', 'a.example', '/setx/?a=1', 'GET', {fastcgi => 'SCRIPT_NAME=/setx/|X=v-1'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root /srv/www;
        fastcgi_param X_SERVER server;
        location /own/ {
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_param QUERY_STRING $query_string;
            fastcgi_param REQUEST_METHOD $request_method;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /inherit/ {
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /index/ {
            fastcgi_index index.php;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location ~ ^/split/.+\.php(/|$) {
            fastcgi_split_path_info ^(.+\.php)(/.*)$;
            fastcgi_param SCRIPT_NAME $fastcgi_script_name;
            fastcgi_param PATH_INFO $fastcgi_path_info;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /empty/ {
            fastcgi_param CONTENT_TYPE $content_type if_not_empty;
            fastcgi_param CONTENT_LENGTH $content_length;
            fastcgi_param SERVER_NAME $server_name;
            fastcgi_param SERVER_PORT $server_port;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /alias/ {
            alias /srv/other/;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            fastcgi_param X $x;
            fastcgi_param SCRIPT_NAME $uri;
            fastcgi_pass 127.0.0.1:%%PORT_8083%%;
        }
    }
END
	['proxy_headers: default Host, from http', '8080', 'a.example', '/default/', 'GET', {proxy_headers => 'X-A=http|X-B=|Host=127.0.0.1:%%PORT_8082%%'},
		<<'END'],
    proxy_set_header X-A http;
    upstream u {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /default/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /host/ {
            proxy_set_header Host $host;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /own/ {
            proxy_set_header X-B "$uri $arg_a";
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /empty/ {
            proxy_set_header X-A "";
            proxy_set_header X-B b;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /name/ {
            proxy_pass http://u;
        }
        location /proxy_host/ {
            proxy_set_header X-B $proxy_host;
            proxy_pass http://u;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            proxy_set_header X-A $uri;
            proxy_set_header X-B $request_uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            proxy_set_header X-A $x;
            proxy_set_header X-B $uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        proxy_set_header X-B server;
        location / {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "X-A=$http_x_a|X-B=$http_x_b|Host=$http_host";
        }
    }
END
	['proxy_headers: Host $host, location\'s own drop http\'s', '8080', 'a.example', '/host/', 'GET', {proxy_headers => 'X-A=|X-B=|Host=a.example'},
		<<'END'],
    proxy_set_header X-A http;
    upstream u {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /default/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /host/ {
            proxy_set_header Host $host;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /own/ {
            proxy_set_header X-B "$uri $arg_a";
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /empty/ {
            proxy_set_header X-A "";
            proxy_set_header X-B b;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /name/ {
            proxy_pass http://u;
        }
        location /proxy_host/ {
            proxy_set_header X-B $proxy_host;
            proxy_pass http://u;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            proxy_set_header X-A $uri;
            proxy_set_header X-B $request_uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            proxy_set_header X-A $x;
            proxy_set_header X-B $uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        proxy_set_header X-B server;
        location / {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "X-A=$http_x_a|X-B=$http_x_b|Host=$http_host";
        }
    }
END
	['proxy_headers: variables', '8080', 'a.example', '/own/x?a=1', 'GET', {proxy_headers => 'X-A=|X-B=/own/x 1|Host=127.0.0.1:%%PORT_8082%%'},
		<<'END'],
    proxy_set_header X-A http;
    upstream u {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /default/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /host/ {
            proxy_set_header Host $host;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /own/ {
            proxy_set_header X-B "$uri $arg_a";
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /empty/ {
            proxy_set_header X-A "";
            proxy_set_header X-B b;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /name/ {
            proxy_pass http://u;
        }
        location /proxy_host/ {
            proxy_set_header X-B $proxy_host;
            proxy_pass http://u;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            proxy_set_header X-A $uri;
            proxy_set_header X-B $request_uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            proxy_set_header X-A $x;
            proxy_set_header X-B $uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        proxy_set_header X-B server;
        location / {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "X-A=$http_x_a|X-B=$http_x_b|Host=$http_host";
        }
    }
END
	['proxy_headers: empty value', '8080', 'a.example', '/empty/', 'GET', {proxy_headers => 'X-A=|X-B=b|Host=127.0.0.1:%%PORT_8082%%'},
		<<'END'],
    proxy_set_header X-A http;
    upstream u {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /default/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /host/ {
            proxy_set_header Host $host;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /own/ {
            proxy_set_header X-B "$uri $arg_a";
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /empty/ {
            proxy_set_header X-A "";
            proxy_set_header X-B b;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /name/ {
            proxy_pass http://u;
        }
        location /proxy_host/ {
            proxy_set_header X-B $proxy_host;
            proxy_pass http://u;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            proxy_set_header X-A $uri;
            proxy_set_header X-B $request_uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            proxy_set_header X-A $x;
            proxy_set_header X-B $uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        proxy_set_header X-B server;
        location / {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "X-A=$http_x_a|X-B=$http_x_b|Host=$http_host";
        }
    }
END
	['proxy_headers: upstream name as Host', '8080', 'a.example', '/name/', 'GET', {proxy_headers => 'X-A=http|X-B=|Host=u'},
		<<'END'],
    proxy_set_header X-A http;
    upstream u {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /default/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /host/ {
            proxy_set_header Host $host;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /own/ {
            proxy_set_header X-B "$uri $arg_a";
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /empty/ {
            proxy_set_header X-A "";
            proxy_set_header X-B b;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /name/ {
            proxy_pass http://u;
        }
        location /proxy_host/ {
            proxy_set_header X-B $proxy_host;
            proxy_pass http://u;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            proxy_set_header X-A $uri;
            proxy_set_header X-B $request_uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            proxy_set_header X-A $x;
            proxy_set_header X-B $uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        proxy_set_header X-B server;
        location / {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "X-A=$http_x_a|X-B=$http_x_b|Host=$http_host";
        }
    }
END
	['proxy_headers: $proxy_host', '8080', 'a.example', '/proxy_host/', 'GET', {proxy_headers => 'X-A=|X-B=u|Host=u'},
		<<'END'],
    proxy_set_header X-A http;
    upstream u {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /default/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /host/ {
            proxy_set_header Host $host;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /own/ {
            proxy_set_header X-B "$uri $arg_a";
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /empty/ {
            proxy_set_header X-A "";
            proxy_set_header X-B b;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /name/ {
            proxy_pass http://u;
        }
        location /proxy_host/ {
            proxy_set_header X-B $proxy_host;
            proxy_pass http://u;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            proxy_set_header X-A $uri;
            proxy_set_header X-B $request_uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            proxy_set_header X-A $x;
            proxy_set_header X-B $uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        proxy_set_header X-B server;
        location / {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "X-A=$http_x_a|X-B=$http_x_b|Host=$http_host";
        }
    }
END
	['proxy_headers: server\'s own drop http\'s', '8080', 'b.example', '/', 'GET', {proxy_headers => 'X-A=|X-B=server|Host=127.0.0.1:%%PORT_8082%%'},
		<<'END'],
    proxy_set_header X-A http;
    upstream u {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /default/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /host/ {
            proxy_set_header Host $host;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /own/ {
            proxy_set_header X-B "$uri $arg_a";
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /empty/ {
            proxy_set_header X-A "";
            proxy_set_header X-B b;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /name/ {
            proxy_pass http://u;
        }
        location /proxy_host/ {
            proxy_set_header X-B $proxy_host;
            proxy_pass http://u;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            proxy_set_header X-A $uri;
            proxy_set_header X-B $request_uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            proxy_set_header X-A $x;
            proxy_set_header X-B $uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        proxy_set_header X-B server;
        location / {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "X-A=$http_x_a|X-B=$http_x_b|Host=$http_host";
        }
    }
END
	['proxy_headers: $uri after rewrite ... break, $request_uri not', '8080', 'a.example', '/rw/z?q=1', 'GET', {proxy_headers => 'X-A=/new/z|X-B=/rw/z?q=1|Host=127.0.0.1:%%PORT_8082%%'},
		<<'END'],
    proxy_set_header X-A http;
    upstream u {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /default/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /host/ {
            proxy_set_header Host $host;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /own/ {
            proxy_set_header X-B "$uri $arg_a";
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /empty/ {
            proxy_set_header X-A "";
            proxy_set_header X-B b;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /name/ {
            proxy_pass http://u;
        }
        location /proxy_host/ {
            proxy_set_header X-B $proxy_host;
            proxy_pass http://u;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            proxy_set_header X-A $uri;
            proxy_set_header X-B $request_uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            proxy_set_header X-A $x;
            proxy_set_header X-B $uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        proxy_set_header X-B server;
        location / {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "X-A=$http_x_a|X-B=$http_x_b|Host=$http_host";
        }
    }
END
	['proxy_headers: a variable set by set', '8080', 'a.example', '/setx/a?a=1', 'GET', {proxy_headers => 'X-A=v-1|X-B=/setx/a|Host=127.0.0.1:%%PORT_8082%%'},
		<<'END'],
    proxy_set_header X-A http;
    upstream u {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /default/ {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /host/ {
            proxy_set_header Host $host;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /own/ {
            proxy_set_header X-B "$uri $arg_a";
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /empty/ {
            proxy_set_header X-A "";
            proxy_set_header X-B b;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /name/ {
            proxy_pass http://u;
        }
        location /proxy_host/ {
            proxy_set_header X-B $proxy_host;
            proxy_pass http://u;
        }
        location /rw/ {
            rewrite ^/rw/(.*)$ /new/$1 break;
            proxy_set_header X-A $uri;
            proxy_set_header X-B $request_uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
        location /setx/ {
            set $x "v-$arg_a";
            proxy_set_header X-A $x;
            proxy_set_header X-B $uri;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        proxy_set_header X-B server;
        location / {
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "X-A=$http_x_a|X-B=$http_x_b|Host=$http_host";
        }
    }
END
	['if: $arg_x equal', '8080', 'a.example', '/eq/?x=1', 'GET', {if => 'i1'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i3 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i4 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i5 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i6 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i7 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /eq/ {
            proxy_pass http://none;
            if ($arg_x = 1) { # i1
                proxy_pass http://i1;
            }
        }
        location /re/ {
            proxy_pass http://none;
            if ($arg_x ~ ^a\d+$) { # i2
                proxy_pass http://i2;
            }
        }
        location /host/ {
            proxy_pass http://none;
            if ($http_host ~* ^b\.) { # i3
                proxy_pass http://i3;
            }
        }
        location /method/ {
            proxy_pass http://none;
            if ($request_method = POST) { # i4
                proxy_pass http://i4;
            }
            if ($request_method = GET) { # i5
                proxy_pass http://i5;
            }
        }
        location /two/ {
            proxy_pass http://none;
            if ($arg_a) { # i6
                proxy_pass http://i6;
            }
            if ($arg_b) { # i7
                proxy_pass http://i7;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "H:$http_host";
        }
    }
END
	['if: $arg_x not equal', '8080', 'a.example', '/eq/?x=2', 'GET', {if => 'none'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i3 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i4 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i5 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i6 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i7 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /eq/ {
            proxy_pass http://none;
            if ($arg_x = 1) { # i1
                proxy_pass http://i1;
            }
        }
        location /re/ {
            proxy_pass http://none;
            if ($arg_x ~ ^a\d+$) { # i2
                proxy_pass http://i2;
            }
        }
        location /host/ {
            proxy_pass http://none;
            if ($http_host ~* ^b\.) { # i3
                proxy_pass http://i3;
            }
        }
        location /method/ {
            proxy_pass http://none;
            if ($request_method = POST) { # i4
                proxy_pass http://i4;
            }
            if ($request_method = GET) { # i5
                proxy_pass http://i5;
            }
        }
        location /two/ {
            proxy_pass http://none;
            if ($arg_a) { # i6
                proxy_pass http://i6;
            }
            if ($arg_b) { # i7
                proxy_pass http://i7;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "H:$http_host";
        }
    }
END
	['if: $arg_x regex', '8080', 'a.example', '/re/?x=a12', 'GET', {if => 'i2'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i3 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i4 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i5 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i6 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i7 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /eq/ {
            proxy_pass http://none;
            if ($arg_x = 1) { # i1
                proxy_pass http://i1;
            }
        }
        location /re/ {
            proxy_pass http://none;
            if ($arg_x ~ ^a\d+$) { # i2
                proxy_pass http://i2;
            }
        }
        location /host/ {
            proxy_pass http://none;
            if ($http_host ~* ^b\.) { # i3
                proxy_pass http://i3;
            }
        }
        location /method/ {
            proxy_pass http://none;
            if ($request_method = POST) { # i4
                proxy_pass http://i4;
            }
            if ($request_method = GET) { # i5
                proxy_pass http://i5;
            }
        }
        location /two/ {
            proxy_pass http://none;
            if ($arg_a) { # i6
                proxy_pass http://i6;
            }
            if ($arg_b) { # i7
                proxy_pass http://i7;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "H:$http_host";
        }
    }
END
	['if: $arg_x regex, no match', '8080', 'a.example', '/re/?x=b', 'GET', {if => 'none'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i3 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i4 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i5 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i6 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i7 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /eq/ {
            proxy_pass http://none;
            if ($arg_x = 1) { # i1
                proxy_pass http://i1;
            }
        }
        location /re/ {
            proxy_pass http://none;
            if ($arg_x ~ ^a\d+$) { # i2
                proxy_pass http://i2;
            }
        }
        location /host/ {
            proxy_pass http://none;
            if ($http_host ~* ^b\.) { # i3
                proxy_pass http://i3;
            }
        }
        location /method/ {
            proxy_pass http://none;
            if ($request_method = POST) { # i4
                proxy_pass http://i4;
            }
            if ($request_method = GET) { # i5
                proxy_pass http://i5;
            }
        }
        location /two/ {
            proxy_pass http://none;
            if ($arg_a) { # i6
                proxy_pass http://i6;
            }
            if ($arg_b) { # i7
                proxy_pass http://i7;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "H:$http_host";
        }
    }
END
	['if: $http_host regex, case-insensitive', '8080', 'B.example', '/host/', 'GET', {if => 'i3'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i3 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i4 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i5 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i6 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i7 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /eq/ {
            proxy_pass http://none;
            if ($arg_x = 1) { # i1
                proxy_pass http://i1;
            }
        }
        location /re/ {
            proxy_pass http://none;
            if ($arg_x ~ ^a\d+$) { # i2
                proxy_pass http://i2;
            }
        }
        location /host/ {
            proxy_pass http://none;
            if ($http_host ~* ^b\.) { # i3
                proxy_pass http://i3;
            }
        }
        location /method/ {
            proxy_pass http://none;
            if ($request_method = POST) { # i4
                proxy_pass http://i4;
            }
            if ($request_method = GET) { # i5
                proxy_pass http://i5;
            }
        }
        location /two/ {
            proxy_pass http://none;
            if ($arg_a) { # i6
                proxy_pass http://i6;
            }
            if ($arg_b) { # i7
                proxy_pass http://i7;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "H:$http_host";
        }
    }
END
	['if: $http_host regex, no match', '8080', 'a.example', '/host/', 'GET', {if => 'none'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i3 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i4 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i5 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i6 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i7 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /eq/ {
            proxy_pass http://none;
            if ($arg_x = 1) { # i1
                proxy_pass http://i1;
            }
        }
        location /re/ {
            proxy_pass http://none;
            if ($arg_x ~ ^a\d+$) { # i2
                proxy_pass http://i2;
            }
        }
        location /host/ {
            proxy_pass http://none;
            if ($http_host ~* ^b\.) { # i3
                proxy_pass http://i3;
            }
        }
        location /method/ {
            proxy_pass http://none;
            if ($request_method = POST) { # i4
                proxy_pass http://i4;
            }
            if ($request_method = GET) { # i5
                proxy_pass http://i5;
            }
        }
        location /two/ {
            proxy_pass http://none;
            if ($arg_a) { # i6
                proxy_pass http://i6;
            }
            if ($arg_b) { # i7
                proxy_pass http://i7;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "H:$http_host";
        }
    }
END
	['if: $request_method, second of two', '8080', 'a.example', '/method/', 'GET', {if => 'i5'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i3 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i4 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i5 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i6 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i7 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /eq/ {
            proxy_pass http://none;
            if ($arg_x = 1) { # i1
                proxy_pass http://i1;
            }
        }
        location /re/ {
            proxy_pass http://none;
            if ($arg_x ~ ^a\d+$) { # i2
                proxy_pass http://i2;
            }
        }
        location /host/ {
            proxy_pass http://none;
            if ($http_host ~* ^b\.) { # i3
                proxy_pass http://i3;
            }
        }
        location /method/ {
            proxy_pass http://none;
            if ($request_method = POST) { # i4
                proxy_pass http://i4;
            }
            if ($request_method = GET) { # i5
                proxy_pass http://i5;
            }
        }
        location /two/ {
            proxy_pass http://none;
            if ($arg_a) { # i6
                proxy_pass http://i6;
            }
            if ($arg_b) { # i7
                proxy_pass http://i7;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "H:$http_host";
        }
    }
END
	['if: first of two', '8080', 'a.example', '/two/?a=1', 'GET', {if => 'i6'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i3 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i4 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i5 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i6 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i7 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /eq/ {
            proxy_pass http://none;
            if ($arg_x = 1) { # i1
                proxy_pass http://i1;
            }
        }
        location /re/ {
            proxy_pass http://none;
            if ($arg_x ~ ^a\d+$) { # i2
                proxy_pass http://i2;
            }
        }
        location /host/ {
            proxy_pass http://none;
            if ($http_host ~* ^b\.) { # i3
                proxy_pass http://i3;
            }
        }
        location /method/ {
            proxy_pass http://none;
            if ($request_method = POST) { # i4
                proxy_pass http://i4;
            }
            if ($request_method = GET) { # i5
                proxy_pass http://i5;
            }
        }
        location /two/ {
            proxy_pass http://none;
            if ($arg_a) { # i6
                proxy_pass http://i6;
            }
            if ($arg_b) { # i7
                proxy_pass http://i7;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "H:$http_host";
        }
    }
END
	['if: both of two, the last', '8080', 'a.example', '/two/?a=1&b=1', 'GET', {if => 'i7'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i3 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i4 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i5 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i6 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i7 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /eq/ {
            proxy_pass http://none;
            if ($arg_x = 1) { # i1
                proxy_pass http://i1;
            }
        }
        location /re/ {
            proxy_pass http://none;
            if ($arg_x ~ ^a\d+$) { # i2
                proxy_pass http://i2;
            }
        }
        location /host/ {
            proxy_pass http://none;
            if ($http_host ~* ^b\.) { # i3
                proxy_pass http://i3;
            }
        }
        location /method/ {
            proxy_pass http://none;
            if ($request_method = POST) { # i4
                proxy_pass http://i4;
            }
            if ($request_method = GET) { # i5
                proxy_pass http://i5;
            }
        }
        location /two/ {
            proxy_pass http://none;
            if ($arg_a) { # i6
                proxy_pass http://i6;
            }
            if ($arg_b) { # i7
                proxy_pass http://i7;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "H:$http_host";
        }
    }
END
	['if: none of two', '8080', 'a.example', '/two/?a=0', 'GET', {if => 'none'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i3 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i4 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i5 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i6 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream i7 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /eq/ {
            proxy_pass http://none;
            if ($arg_x = 1) { # i1
                proxy_pass http://i1;
            }
        }
        location /re/ {
            proxy_pass http://none;
            if ($arg_x ~ ^a\d+$) { # i2
                proxy_pass http://i2;
            }
        }
        location /host/ {
            proxy_pass http://none;
            if ($http_host ~* ^b\.) { # i3
                proxy_pass http://i3;
            }
        }
        location /method/ {
            proxy_pass http://none;
            if ($request_method = POST) { # i4
                proxy_pass http://i4;
            }
            if ($request_method = GET) { # i5
                proxy_pass http://i5;
            }
        }
        location /two/ {
            proxy_pass http://none;
            if ($arg_a) { # i6
                proxy_pass http://i6;
            }
            if ($arg_b) { # i7
                proxy_pass http://i7;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "H:$http_host";
        }
    }
END
	['limit_except: GET listed, GET', '8080', 'a.example', '/get/', 'GET', {limit_except => 'none'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /get/ {
            proxy_pass http://none;
            limit_except GET { # e1
                proxy_pass http://e1;
            }
        }
        location /getpost/ {
            proxy_pass http://none;
            limit_except GET POST { # e2
                proxy_pass http://e2;
            }
        }
        location /deny/ {
            proxy_pass http://none;
            limit_except GET { # e3
                deny all;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            add_header X-U $http_host;
            return 200 "H:$http_host";
        }
    }
END
	['limit_except: GET listed, HEAD', '8080', 'a.example', '/get/', 'HEAD', {limit_except => 'none'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /get/ {
            proxy_pass http://none;
            limit_except GET { # e1
                proxy_pass http://e1;
            }
        }
        location /getpost/ {
            proxy_pass http://none;
            limit_except GET POST { # e2
                proxy_pass http://e2;
            }
        }
        location /deny/ {
            proxy_pass http://none;
            limit_except GET { # e3
                deny all;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            add_header X-U $http_host;
            return 200 "H:$http_host";
        }
    }
END
	['limit_except: GET listed, POST', '8080', 'a.example', '/get/', 'POST', {limit_except => 'e1'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /get/ {
            proxy_pass http://none;
            limit_except GET { # e1
                proxy_pass http://e1;
            }
        }
        location /getpost/ {
            proxy_pass http://none;
            limit_except GET POST { # e2
                proxy_pass http://e2;
            }
        }
        location /deny/ {
            proxy_pass http://none;
            limit_except GET { # e3
                deny all;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            add_header X-U $http_host;
            return 200 "H:$http_host";
        }
    }
END
	['limit_except: GET listed, DELETE', '8080', 'a.example', '/get/', 'DELETE', {limit_except => 'e1'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /get/ {
            proxy_pass http://none;
            limit_except GET { # e1
                proxy_pass http://e1;
            }
        }
        location /getpost/ {
            proxy_pass http://none;
            limit_except GET POST { # e2
                proxy_pass http://e2;
            }
        }
        location /deny/ {
            proxy_pass http://none;
            limit_except GET { # e3
                deny all;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            add_header X-U $http_host;
            return 200 "H:$http_host";
        }
    }
END
	['limit_except: GET POST listed, POST', '8080', 'a.example', '/getpost/', 'POST', {limit_except => 'none'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /get/ {
            proxy_pass http://none;
            limit_except GET { # e1
                proxy_pass http://e1;
            }
        }
        location /getpost/ {
            proxy_pass http://none;
            limit_except GET POST { # e2
                proxy_pass http://e2;
            }
        }
        location /deny/ {
            proxy_pass http://none;
            limit_except GET { # e3
                deny all;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            add_header X-U $http_host;
            return 200 "H:$http_host";
        }
    }
END
	['limit_except: GET POST listed, PUT', '8080', 'a.example', '/getpost/', 'PUT', {limit_except => 'e2'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /get/ {
            proxy_pass http://none;
            limit_except GET { # e1
                proxy_pass http://e1;
            }
        }
        location /getpost/ {
            proxy_pass http://none;
            limit_except GET POST { # e2
                proxy_pass http://e2;
            }
        }
        location /deny/ {
            proxy_pass http://none;
            limit_except GET { # e3
                deny all;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            add_header X-U $http_host;
            return 200 "H:$http_host";
        }
    }
END
	['limit_except: deny all, GET', '8080', 'a.example', '/deny/', 'GET', {limit_except => 'none'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /get/ {
            proxy_pass http://none;
            limit_except GET { # e1
                proxy_pass http://e1;
            }
        }
        location /getpost/ {
            proxy_pass http://none;
            limit_except GET POST { # e2
                proxy_pass http://e2;
            }
        }
        location /deny/ {
            proxy_pass http://none;
            limit_except GET { # e3
                deny all;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            add_header X-U $http_host;
            return 200 "H:$http_host";
        }
    }
END
	['limit_except: deny all, POST', '8080', 'a.example', '/deny/', 'POST', {limit_except => '403'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream e2 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location /get/ {
            proxy_pass http://none;
            limit_except GET { # e1
                proxy_pass http://e1;
            }
        }
        location /getpost/ {
            proxy_pass http://none;
            limit_except GET POST { # e2
                proxy_pass http://e2;
            }
        }
        location /deny/ {
            proxy_pass http://none;
            limit_except GET { # e3
                deny all;
            }
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            add_header X-U $http_host;
            return 200 "H:$http_host";
        }
    }
END
	['rewrite: break, proxy_pass\'s URI part left out', '8080', 'a.example', '/brk/z?q=1', 'GET', {rewrite => 'up=rb uri=/b/z?q=1'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rb {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rl {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream r1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rv {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        rewrite ^/old/(.*)$ /tgt/$1;
        location /brk/ {
            rewrite ^/brk/(.*)$ /b/$1 break;
            proxy_pass http://rb/x/;
        }
        location /lst/ {
            rewrite ^/lst/(.*)$ /tgt/$1 last;
            proxy_pass http://none;
        }
        location /tgt/ {
            proxy_pass http://rl;
        }
        location /perm/ {
            rewrite ^/perm/(.*)$ http://e.example/$1 permanent;
            proxy_pass http://none;
        }
        location /red/ {
            rewrite ^/red/(.*)$ http://e.example/r/$1 redirect;
            proxy_pass http://none;
        }
        location /ret/ {
            return 302 http://e.example/ret;
        }
        location /txt/ {
            return 200 "text $uri";
        }
        location /set/ {
            set $x $arg_v;
            proxy_pass http://none;
            if ($x = 1) {
                proxy_pass http://r1;
            }
        }
        location /var/ {
            set $up rv;
            proxy_pass http://$up/;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "R:$http_host $request_uri";
        }
    }
END
	['rewrite: last, another location', '8080', 'a.example', '/lst/z', 'GET', {rewrite => 'up=rl uri=/tgt/z'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rb {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rl {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream r1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rv {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        rewrite ^/old/(.*)$ /tgt/$1;
        location /brk/ {
            rewrite ^/brk/(.*)$ /b/$1 break;
            proxy_pass http://rb/x/;
        }
        location /lst/ {
            rewrite ^/lst/(.*)$ /tgt/$1 last;
            proxy_pass http://none;
        }
        location /tgt/ {
            proxy_pass http://rl;
        }
        location /perm/ {
            rewrite ^/perm/(.*)$ http://e.example/$1 permanent;
            proxy_pass http://none;
        }
        location /red/ {
            rewrite ^/red/(.*)$ http://e.example/r/$1 redirect;
            proxy_pass http://none;
        }
        location /ret/ {
            return 302 http://e.example/ret;
        }
        location /txt/ {
            return 200 "text $uri";
        }
        location /set/ {
            set $x $arg_v;
            proxy_pass http://none;
            if ($x = 1) {
                proxy_pass http://r1;
            }
        }
        location /var/ {
            set $up rv;
            proxy_pass http://$up/;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "R:$http_host $request_uri";
        }
    }
END
	['rewrite: permanent', '8080', 'a.example', '/perm/z', 'GET', {rewrite => '301 http://e.example/z'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rb {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rl {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream r1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rv {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        rewrite ^/old/(.*)$ /tgt/$1;
        location /brk/ {
            rewrite ^/brk/(.*)$ /b/$1 break;
            proxy_pass http://rb/x/;
        }
        location /lst/ {
            rewrite ^/lst/(.*)$ /tgt/$1 last;
            proxy_pass http://none;
        }
        location /tgt/ {
            proxy_pass http://rl;
        }
        location /perm/ {
            rewrite ^/perm/(.*)$ http://e.example/$1 permanent;
            proxy_pass http://none;
        }
        location /red/ {
            rewrite ^/red/(.*)$ http://e.example/r/$1 redirect;
            proxy_pass http://none;
        }
        location /ret/ {
            return 302 http://e.example/ret;
        }
        location /txt/ {
            return 200 "text $uri";
        }
        location /set/ {
            set $x $arg_v;
            proxy_pass http://none;
            if ($x = 1) {
                proxy_pass http://r1;
            }
        }
        location /var/ {
            set $up rv;
            proxy_pass http://$up/;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "R:$http_host $request_uri";
        }
    }
END
	['rewrite: redirect', '8080', 'a.example', '/red/z', 'GET', {rewrite => '302 http://e.example/r/z'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rb {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rl {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream r1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rv {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        rewrite ^/old/(.*)$ /tgt/$1;
        location /brk/ {
            rewrite ^/brk/(.*)$ /b/$1 break;
            proxy_pass http://rb/x/;
        }
        location /lst/ {
            rewrite ^/lst/(.*)$ /tgt/$1 last;
            proxy_pass http://none;
        }
        location /tgt/ {
            proxy_pass http://rl;
        }
        location /perm/ {
            rewrite ^/perm/(.*)$ http://e.example/$1 permanent;
            proxy_pass http://none;
        }
        location /red/ {
            rewrite ^/red/(.*)$ http://e.example/r/$1 redirect;
            proxy_pass http://none;
        }
        location /ret/ {
            return 302 http://e.example/ret;
        }
        location /txt/ {
            return 200 "text $uri";
        }
        location /set/ {
            set $x $arg_v;
            proxy_pass http://none;
            if ($x = 1) {
                proxy_pass http://r1;
            }
        }
        location /var/ {
            set $up rv;
            proxy_pass http://$up/;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "R:$http_host $request_uri";
        }
    }
END
	['rewrite: return 302 URL', '8080', 'a.example', '/ret/', 'GET', {rewrite => '302 http://e.example/ret'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rb {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rl {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream r1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rv {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        rewrite ^/old/(.*)$ /tgt/$1;
        location /brk/ {
            rewrite ^/brk/(.*)$ /b/$1 break;
            proxy_pass http://rb/x/;
        }
        location /lst/ {
            rewrite ^/lst/(.*)$ /tgt/$1 last;
            proxy_pass http://none;
        }
        location /tgt/ {
            proxy_pass http://rl;
        }
        location /perm/ {
            rewrite ^/perm/(.*)$ http://e.example/$1 permanent;
            proxy_pass http://none;
        }
        location /red/ {
            rewrite ^/red/(.*)$ http://e.example/r/$1 redirect;
            proxy_pass http://none;
        }
        location /ret/ {
            return 302 http://e.example/ret;
        }
        location /txt/ {
            return 200 "text $uri";
        }
        location /set/ {
            set $x $arg_v;
            proxy_pass http://none;
            if ($x = 1) {
                proxy_pass http://r1;
            }
        }
        location /var/ {
            set $up rv;
            proxy_pass http://$up/;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "R:$http_host $request_uri";
        }
    }
END
	['rewrite: return 200 text', '8080', 'a.example', '/txt/', 'GET', {rewrite => '200 text /txt/'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rb {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rl {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream r1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rv {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        rewrite ^/old/(.*)$ /tgt/$1;
        location /brk/ {
            rewrite ^/brk/(.*)$ /b/$1 break;
            proxy_pass http://rb/x/;
        }
        location /lst/ {
            rewrite ^/lst/(.*)$ /tgt/$1 last;
            proxy_pass http://none;
        }
        location /tgt/ {
            proxy_pass http://rl;
        }
        location /perm/ {
            rewrite ^/perm/(.*)$ http://e.example/$1 permanent;
            proxy_pass http://none;
        }
        location /red/ {
            rewrite ^/red/(.*)$ http://e.example/r/$1 redirect;
            proxy_pass http://none;
        }
        location /ret/ {
            return 302 http://e.example/ret;
        }
        location /txt/ {
            return 200 "text $uri";
        }
        location /set/ {
            set $x $arg_v;
            proxy_pass http://none;
            if ($x = 1) {
                proxy_pass http://r1;
            }
        }
        location /var/ {
            set $up rv;
            proxy_pass http://$up/;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "R:$http_host $request_uri";
        }
    }
END
	['rewrite: set, if on it holds', '8080', 'a.example', '/set/?v=1', 'GET', {rewrite => 'up=r1 uri=/set/?v=1'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rb {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rl {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream r1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rv {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        rewrite ^/old/(.*)$ /tgt/$1;
        location /brk/ {
            rewrite ^/brk/(.*)$ /b/$1 break;
            proxy_pass http://rb/x/;
        }
        location /lst/ {
            rewrite ^/lst/(.*)$ /tgt/$1 last;
            proxy_pass http://none;
        }
        location /tgt/ {
            proxy_pass http://rl;
        }
        location /perm/ {
            rewrite ^/perm/(.*)$ http://e.example/$1 permanent;
            proxy_pass http://none;
        }
        location /red/ {
            rewrite ^/red/(.*)$ http://e.example/r/$1 redirect;
            proxy_pass http://none;
        }
        location /ret/ {
            return 302 http://e.example/ret;
        }
        location /txt/ {
            return 200 "text $uri";
        }
        location /set/ {
            set $x $arg_v;
            proxy_pass http://none;
            if ($x = 1) {
                proxy_pass http://r1;
            }
        }
        location /var/ {
            set $up rv;
            proxy_pass http://$up/;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "R:$http_host $request_uri";
        }
    }
END
	['rewrite: set, if on it does not hold', '8080', 'a.example', '/set/?v=2', 'GET', {rewrite => 'up=none uri=/set/?v=2'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rb {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rl {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream r1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rv {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        rewrite ^/old/(.*)$ /tgt/$1;
        location /brk/ {
            rewrite ^/brk/(.*)$ /b/$1 break;
            proxy_pass http://rb/x/;
        }
        location /lst/ {
            rewrite ^/lst/(.*)$ /tgt/$1 last;
            proxy_pass http://none;
        }
        location /tgt/ {
            proxy_pass http://rl;
        }
        location /perm/ {
            rewrite ^/perm/(.*)$ http://e.example/$1 permanent;
            proxy_pass http://none;
        }
        location /red/ {
            rewrite ^/red/(.*)$ http://e.example/r/$1 redirect;
            proxy_pass http://none;
        }
        location /ret/ {
            return 302 http://e.example/ret;
        }
        location /txt/ {
            return 200 "text $uri";
        }
        location /set/ {
            set $x $arg_v;
            proxy_pass http://none;
            if ($x = 1) {
                proxy_pass http://r1;
            }
        }
        location /var/ {
            set $up rv;
            proxy_pass http://$up/;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "R:$http_host $request_uri";
        }
    }
END
	['rewrite: set, proxy_pass with it', '8080', 'a.example', '/var/a', 'GET', {rewrite => 'up=rv uri=/'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rb {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rl {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream r1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rv {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        rewrite ^/old/(.*)$ /tgt/$1;
        location /brk/ {
            rewrite ^/brk/(.*)$ /b/$1 break;
            proxy_pass http://rb/x/;
        }
        location /lst/ {
            rewrite ^/lst/(.*)$ /tgt/$1 last;
            proxy_pass http://none;
        }
        location /tgt/ {
            proxy_pass http://rl;
        }
        location /perm/ {
            rewrite ^/perm/(.*)$ http://e.example/$1 permanent;
            proxy_pass http://none;
        }
        location /red/ {
            rewrite ^/red/(.*)$ http://e.example/r/$1 redirect;
            proxy_pass http://none;
        }
        location /ret/ {
            return 302 http://e.example/ret;
        }
        location /txt/ {
            return 200 "text $uri";
        }
        location /set/ {
            set $x $arg_v;
            proxy_pass http://none;
            if ($x = 1) {
                proxy_pass http://r1;
            }
        }
        location /var/ {
            set $up rv;
            proxy_pass http://$up/;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "R:$http_host $request_uri";
        }
    }
END
	['rewrite: in the server', '8080', 'a.example', '/old/z', 'GET', {rewrite => 'up=rl uri=/tgt/z'},
		<<'END'],
    upstream none {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rb {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rl {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream r1 {
        server 127.0.0.1:%%PORT_8082%%;
    }
    upstream rv {
        server 127.0.0.1:%%PORT_8082%%;
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        rewrite ^/old/(.*)$ /tgt/$1;
        location /brk/ {
            rewrite ^/brk/(.*)$ /b/$1 break;
            proxy_pass http://rb/x/;
        }
        location /lst/ {
            rewrite ^/lst/(.*)$ /tgt/$1 last;
            proxy_pass http://none;
        }
        location /tgt/ {
            proxy_pass http://rl;
        }
        location /perm/ {
            rewrite ^/perm/(.*)$ http://e.example/$1 permanent;
            proxy_pass http://none;
        }
        location /red/ {
            rewrite ^/red/(.*)$ http://e.example/r/$1 redirect;
            proxy_pass http://none;
        }
        location /ret/ {
            return 302 http://e.example/ret;
        }
        location /txt/ {
            return 200 "text $uri";
        }
        location /set/ {
            set $x $arg_v;
            proxy_pass http://none;
            if ($x = 1) {
                proxy_pass http://r1;
            }
        }
        location /var/ {
            set $up rv;
            proxy_pass http://$up/;
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8082%%;
        location / {
            return 200 "R:$http_host $request_uri";
        }
    }
END
	['file: root from http', '8080', 'b.example', '/h.txt', 'GET', {file => 'h.txt'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root %%TESTDIR%%/s;
        location /inh/ {
        }
        location /own/ {
            root %%TESTDIR%%/o;
            location /own/n/ {
            }
        }
        location /al/ {
            alias %%TESTDIR%%/a/;
        }
        location = /alf {
            alias %%TESTDIR%%/a/f.txt;
        }
        location ~ ^/re/(\w+)/(.*)$ {
            alias %%TESTDIR%%/c/$1/$2;
        }
        location ~ ^/rf/ {
            alias %%TESTDIR%%/a/f.txt;
        }
        location /i/ {
            alias %%TESTDIR%%/d/;
            location /i/n/ {
            }
        }
        location /ix/ {
            index none.html i2.html;
        }
        location /dx/ {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        location / {
        }
    }
END
	['file: root from the server', '8080', 'a.example', '/inh/a.txt', 'GET', {file => 's/inh/a.txt'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root %%TESTDIR%%/s;
        location /inh/ {
        }
        location /own/ {
            root %%TESTDIR%%/o;
            location /own/n/ {
            }
        }
        location /al/ {
            alias %%TESTDIR%%/a/;
        }
        location = /alf {
            alias %%TESTDIR%%/a/f.txt;
        }
        location ~ ^/re/(\w+)/(.*)$ {
            alias %%TESTDIR%%/c/$1/$2;
        }
        location ~ ^/rf/ {
            alias %%TESTDIR%%/a/f.txt;
        }
        location /i/ {
            alias %%TESTDIR%%/d/;
            location /i/n/ {
            }
        }
        location /ix/ {
            index none.html i2.html;
        }
        location /dx/ {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        location / {
        }
    }
END
	['file: root from the server, escaped URI', '8080', 'a.example', '/inh/a%20b.txt?q=1', 'GET', {file => 's/inh/a b.txt'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root %%TESTDIR%%/s;
        location /inh/ {
        }
        location /own/ {
            root %%TESTDIR%%/o;
            location /own/n/ {
            }
        }
        location /al/ {
            alias %%TESTDIR%%/a/;
        }
        location = /alf {
            alias %%TESTDIR%%/a/f.txt;
        }
        location ~ ^/re/(\w+)/(.*)$ {
            alias %%TESTDIR%%/c/$1/$2;
        }
        location ~ ^/rf/ {
            alias %%TESTDIR%%/a/f.txt;
        }
        location /i/ {
            alias %%TESTDIR%%/d/;
            location /i/n/ {
            }
        }
        location /ix/ {
            index none.html i2.html;
        }
        location /dx/ {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        location / {
        }
    }
END
	['file: location\'s own root', '8080', 'a.example', '/own/a.txt', 'GET', {file => 'o/own/a.txt'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root %%TESTDIR%%/s;
        location /inh/ {
        }
        location /own/ {
            root %%TESTDIR%%/o;
            location /own/n/ {
            }
        }
        location /al/ {
            alias %%TESTDIR%%/a/;
        }
        location = /alf {
            alias %%TESTDIR%%/a/f.txt;
        }
        location ~ ^/re/(\w+)/(.*)$ {
            alias %%TESTDIR%%/c/$1/$2;
        }
        location ~ ^/rf/ {
            alias %%TESTDIR%%/a/f.txt;
        }
        location /i/ {
            alias %%TESTDIR%%/d/;
            location /i/n/ {
            }
        }
        location /ix/ {
            index none.html i2.html;
        }
        location /dx/ {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        location / {
        }
    }
END
	['file: root from the outer location', '8080', 'a.example', '/own/n/a.txt', 'GET', {file => 'o/own/n/a.txt'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root %%TESTDIR%%/s;
        location /inh/ {
        }
        location /own/ {
            root %%TESTDIR%%/o;
            location /own/n/ {
            }
        }
        location /al/ {
            alias %%TESTDIR%%/a/;
        }
        location = /alf {
            alias %%TESTDIR%%/a/f.txt;
        }
        location ~ ^/re/(\w+)/(.*)$ {
            alias %%TESTDIR%%/c/$1/$2;
        }
        location ~ ^/rf/ {
            alias %%TESTDIR%%/a/f.txt;
        }
        location /i/ {
            alias %%TESTDIR%%/d/;
            location /i/n/ {
            }
        }
        location /ix/ {
            index none.html i2.html;
        }
        location /dx/ {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        location / {
        }
    }
END
	['file: alias for a prefix', '8080', 'a.example', '/al/b.txt', 'GET', {file => 'a/b.txt'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root %%TESTDIR%%/s;
        location /inh/ {
        }
        location /own/ {
            root %%TESTDIR%%/o;
            location /own/n/ {
            }
        }
        location /al/ {
            alias %%TESTDIR%%/a/;
        }
        location = /alf {
            alias %%TESTDIR%%/a/f.txt;
        }
        location ~ ^/re/(\w+)/(.*)$ {
            alias %%TESTDIR%%/c/$1/$2;
        }
        location ~ ^/rf/ {
            alias %%TESTDIR%%/a/f.txt;
        }
        location /i/ {
            alias %%TESTDIR%%/d/;
            location /i/n/ {
            }
        }
        location /ix/ {
            index none.html i2.html;
        }
        location /dx/ {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        location / {
        }
    }
END
	['file: alias for an exact location, a file', '8080', 'a.example', '/alf', 'GET', {file => 'a/f.txt'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root %%TESTDIR%%/s;
        location /inh/ {
        }
        location /own/ {
            root %%TESTDIR%%/o;
            location /own/n/ {
            }
        }
        location /al/ {
            alias %%TESTDIR%%/a/;
        }
        location = /alf {
            alias %%TESTDIR%%/a/f.txt;
        }
        location ~ ^/re/(\w+)/(.*)$ {
            alias %%TESTDIR%%/c/$1/$2;
        }
        location ~ ^/rf/ {
            alias %%TESTDIR%%/a/f.txt;
        }
        location /i/ {
            alias %%TESTDIR%%/d/;
            location /i/n/ {
            }
        }
        location /ix/ {
            index none.html i2.html;
        }
        location /dx/ {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        location / {
        }
    }
END
	['file: alias for a regex, with captures', '8080', 'a.example', '/re/x/y.txt', 'GET', {file => 'c/x/y.txt'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root %%TESTDIR%%/s;
        location /inh/ {
        }
        location /own/ {
            root %%TESTDIR%%/o;
            location /own/n/ {
            }
        }
        location /al/ {
            alias %%TESTDIR%%/a/;
        }
        location = /alf {
            alias %%TESTDIR%%/a/f.txt;
        }
        location ~ ^/re/(\w+)/(.*)$ {
            alias %%TESTDIR%%/c/$1/$2;
        }
        location ~ ^/rf/ {
            alias %%TESTDIR%%/a/f.txt;
        }
        location /i/ {
            alias %%TESTDIR%%/d/;
            location /i/n/ {
            }
        }
        location /ix/ {
            index none.html i2.html;
        }
        location /dx/ {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        location / {
        }
    }
END
	['file: alias for a regex, no variables, a file', '8080', 'a.example', '/rf/x/y.txt', 'GET', {file => 'a/f.txt'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root %%TESTDIR%%/s;
        location /inh/ {
        }
        location /own/ {
            root %%TESTDIR%%/o;
            location /own/n/ {
            }
        }
        location /al/ {
            alias %%TESTDIR%%/a/;
        }
        location = /alf {
            alias %%TESTDIR%%/a/f.txt;
        }
        location ~ ^/re/(\w+)/(.*)$ {
            alias %%TESTDIR%%/c/$1/$2;
        }
        location ~ ^/rf/ {
            alias %%TESTDIR%%/a/f.txt;
        }
        location /i/ {
            alias %%TESTDIR%%/d/;
            location /i/n/ {
            }
        }
        location /ix/ {
            index none.html i2.html;
        }
        location /dx/ {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        location / {
        }
    }
END
	['file: alias from the outer prefix location', '8080', 'a.example', '/i/n/b.txt', 'GET', {file => 'd/n/b.txt'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root %%TESTDIR%%/s;
        location /inh/ {
        }
        location /own/ {
            root %%TESTDIR%%/o;
            location /own/n/ {
            }
        }
        location /al/ {
            alias %%TESTDIR%%/a/;
        }
        location = /alf {
            alias %%TESTDIR%%/a/f.txt;
        }
        location ~ ^/re/(\w+)/(.*)$ {
            alias %%TESTDIR%%/c/$1/$2;
        }
        location ~ ^/rf/ {
            alias %%TESTDIR%%/a/f.txt;
        }
        location /i/ {
            alias %%TESTDIR%%/d/;
            location /i/n/ {
            }
        }
        location /ix/ {
            index none.html i2.html;
        }
        location /dx/ {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        location / {
        }
    }
END
	['file: index, the first that exists', '8080', 'a.example', '/ix/', 'GET', {file => 's/ix/i2.html'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root %%TESTDIR%%/s;
        location /inh/ {
        }
        location /own/ {
            root %%TESTDIR%%/o;
            location /own/n/ {
            }
        }
        location /al/ {
            alias %%TESTDIR%%/a/;
        }
        location = /alf {
            alias %%TESTDIR%%/a/f.txt;
        }
        location ~ ^/re/(\w+)/(.*)$ {
            alias %%TESTDIR%%/c/$1/$2;
        }
        location ~ ^/rf/ {
            alias %%TESTDIR%%/a/f.txt;
        }
        location /i/ {
            alias %%TESTDIR%%/d/;
            location /i/n/ {
            }
        }
        location /ix/ {
            index none.html i2.html;
        }
        location /dx/ {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        location / {
        }
    }
END
	['file: default index', '8080', 'a.example', '/dx/', 'GET', {file => 's/dx/index.html'},
		<<'END'],
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        root %%TESTDIR%%/s;
        location /inh/ {
        }
        location /own/ {
            root %%TESTDIR%%/o;
            location /own/n/ {
            }
        }
        location /al/ {
            alias %%TESTDIR%%/a/;
        }
        location = /alf {
            alias %%TESTDIR%%/a/f.txt;
        }
        location ~ ^/re/(\w+)/(.*)$ {
            alias %%TESTDIR%%/c/$1/$2;
        }
        location ~ ^/rf/ {
            alias %%TESTDIR%%/a/f.txt;
        }
        location /i/ {
            alias %%TESTDIR%%/d/;
            location /i/n/ {
            }
        }
        location /ix/ {
            index none.html i2.html;
        }
        location /dx/ {
        }
    }
    server {
        listen 127.0.0.1:%%PORT_8080%%;
        server_name b.example;
        location / {
        }
    }
END
);

my $t = Test::Nginx->new()->has(qw/http rewrite proxy/)
	->plan(eval { my $n = 0; $n += keys %{$_->[5]} for @cases; $n });

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

# On nginx, the FastCGI responder the fastcgi cases pass to, in a child process
# of its own; twinx explain does not connect to it

my $fastcgi_pid;
unless ($twinx) {
	my $server = IO::Socket::INET->new(Proto => 'tcp', LocalAddr => '127.0.0.1:' . port(8083),
		Listen => 5, Reuse => 1) or die "Can't listen on port 8083: $!\n";
	$fastcgi_pid = fork() // die "Can't fork: $!\n";
	if ($fastcgi_pid == 0) {
		fastcgi_echo($server);
		POSIX::_exit(0);
	}
	close $server;
}
END { kill 'TERM', $fastcgi_pid if $fastcgi_pid; }

# The files the file cases serve, each holding "P:" and its own path

for my $f (@files) {
	my $path = $t->testdir() . '/' . $f;
	(my $dir = $path) =~ s!/[^/]*$!!;
	File::Path::make_path($dir);
	$t->write_file($f, "P:$f");
}

my %right = map { $_ => 0 } @columns;
my %all = map { $_ => 0 } @columns;
my %unevaluated = map { $_ => 0 } @columns;

for my $case (@cases) {
	my ($name, $port, $host, $uri, $method, $expected, $conf) = @$case;
	$t->stop() unless $twinx;
	$t->write_file_expand('nginx.conf', conf($conf));
	my %got;
	if ($twinx) {
		%got = twinx_explain($t, $port, $host, $uri, $method);
	} else {
		eval { $t->run(); };
		%got = nginx_answer($port, $host, $uri, $method);
	}
	for my $c (grep { exists $expected->{$_} } @columns) {
		(my $want = $expected->{$c}) =~ s/%%PORT_(\d+)%%/port($1)/ge;
		$all{$c}++;
		$unevaluated{$c}++ if $got{$c} eq 'unevaluated';
		$right{$c}++ if is($got{$c}, $want, "$c, $name");
	}
}

note("$_: $right{$_} of $all{$_}"
	. ($unevaluated{$_} ? " ($unevaluated{$_} unevaluated)" : ''))
	for @columns;

# Test::Nginx's own checks at exit (no alerts) read the log of a server it
# started: on twinx, start it once on the last case's configuration

eval { $t->run(); } if $twinx;

###############################################################################

sub conf {
	my ($conf) = @_;
	return <<'END' . $conf . "}\n";

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

END
}

# READERS: each column's value on nginx, from the answer to the request

sub nginx_answer {
	my ($port, $host, $uri, $method) = @_;
	my $length = $method =~ /^(GET|HEAD)$/ ? '' : "Content-Length: 0\n";
	my $r = http(<<"EOF", PeerAddr => '127.0.0.1:' . port($port));
$method $uri HTTP/1.0
Host: $host
$length
EOF
	return map { $_ => 'no answer' } @columns
		unless defined $r && $r =~ /^(.*?)\x0d\x0a\x0d\x0a(.*)$/s;
	my ($head, $body) = ($1, $2);
	my ($server) = $head =~ /^X-S: (\S+)/mi;
	my ($status) = $head =~ m!^HTTP/\S+ (\d+)!;
	my ($upstream) = $head =~ /^X-U: (\S+)/mi;
	my @headers = $head =~ /^(X-[^:]+: .*?)\x0d?$/mg;
	return (
		server => $server // 'none',
		location => $body =~ /^(l\d+)$/ ? $1 : 'none',
		headers => join('; ', sort @headers),
		uri => $body =~ m!^(/.*)$!s ? $1 : 'none',
		proxy_headers => $body =~ /^(X-A=.*)$/s ? $1 : 'none',
		fastcgi => $body =~ /^F:(.*)$/s ? $1 : 'none',
		if => $body =~ /^H:(.*)$/s ? $1 : 'no answer',
		limit_except => ($status // '') eq '403' ? '403' : $upstream // 'no answer',
		rewrite => rewrite_answer($status, $head, $body),
		file => $body =~ /^P:(.*)$/s ? $1 : ($status // 'no answer'),
	);
}

# The upstream and URI the recording server got, as "up=NAME uri=URI", or the
# status and Location of a redirect, or the status and body of another answer

sub rewrite_answer {
	my ($status, $head, $body) = @_;
	$status //= 'none';
	return "up=$1 uri=$2" if $body =~ /^R:(\S+) (.*)$/s;
	if ($status =~ /^30[1278]$/) {
		my ($location) = $head =~ /^Location: (.*?)\x0d?$/mi;
		return "$status " . ($location // 'none');
	}
	return "$status $body";
}

# A FastCGI responder: for each connection, reads one request's records and
# answers "F:" and the params it got but the HTTP_* ones, sorted, as
# "NAME=VALUE|..."

sub fastcgi_echo {
	my ($server) = @_;
	while (my $c = $server->accept()) {
		my ($params, $id) = ('', 1);
		while (defined(my $h = fastcgi_read($c, 8))) {
			my (undef, $type, $rid, $len, $pad) = unpack('CCnnC', $h);
			my $body = fastcgi_read($c, $len + $pad) // last;
			$id = $rid;
			$params .= substr($body, 0, $len) if $type == 4;
			last if $type == 5 && $len == 0;
		}
		my @sent;
		while (length $params) {
			my @len;
			for (1, 2) {
				if (ord($params) & 0x80) {
					push @len, unpack('N', $params) & 0x7fffffff;
					substr($params, 0, 4) = '';
				} else {
					push @len, ord($params);
					substr($params, 0, 1) = '';
				}
			}
			my $n = substr($params, 0, $len[0]);
			my $v = substr($params, $len[0], $len[1]);
			substr($params, 0, $len[0] + $len[1]) = '';
			push @sent, "$n=$v" unless $n =~ /^HTTP_/;
		}
		my $out = "Content-Type: text/plain\x0d\x0a\x0d\x0aF:" . join('|', sort @sent);
		print $c pack('CCnnCC', 1, 6, $id, length($out), 0, 0) . $out
			. pack('CCnnCC', 1, 6, $id, 0, 0, 0)
			. pack('CCnnCC', 1, 3, $id, 8, 0, 0) . pack('NCCCC', 0, 0, 0, 0, 0);
		close $c;
	}
}

sub fastcgi_read {
	my ($c, $n) = @_;
	my $buf = '';
	while (length($buf) < $n) {
		my $got = sysread($c, $buf, $n - length($buf), length($buf));
		return undef unless $got;
	}
	return $buf;
}

# READERS: each column's value on twinx, from "twinx explain": the tag on the
# line each of its lines names

sub twinx_explain {
	my ($t, $port, $host, $uri, $method) = @_;
	my $d = $t->testdir();
	my $url = 'http://127.0.0.1:' . port($port) . $uri;
	my $out = `cd $d && $Test::Nginx::NGINX explain $d/nginx.conf $method '$url' -H 'Host: $host' 2>&1`;
	my @lines = split /\n/, $t->read_file('nginx.conf');
	my %got = map { $_ => "explain: $out" } @columns;
	for my $c (qw/server location/) {
		if ($out =~ /^$c none$/m) {
			$got{$c} = 'none';
		} elsif ($out =~ /^$c \S*:(\d+)\b/m) {
			my $line = $lines[$1 - 1] // '';
			$got{$c} = $line =~ /# (\w+)$/ ? $1 : "line $1 has no tag";
		}
	}
	if ($out =~ /^location /m) {
		my @headers = $out =~ /^header \S+ \S+ (.*)$/mg;
		$got{headers} = (grep { /^unevaluated / } @headers) ? 'unevaluated'
			: join('; ', sort @headers);
		$got{uri} = $out =~ /^uri \S+ (.*)$/m
			? ($1 =~ /^unevaluated\b/ ? 'unevaluated' : $1) : 'none';
		$got{proxy_headers} = proxy_headers($out);
		$got{fastcgi} = fastcgi_params($out);
		$got{if} = if_taken($out, @lines);
		$got{limit_except} = limit_taken($out, @lines);
		$got{rewrite} = rewrite_said($out);
		$got{file} = file_said($t, $out, $uri, @lines);
	}
	return %got;
}

# The params the "fastcgi_param" lines say are sent, as the FastCGI responder
# answers them

sub fastcgi_params {
	my ($out) = @_;
	return 'none' unless $out =~ /^fastcgi /m;
	my @params = $out =~ /^fastcgi_param \S+ (.*)$/mg;
	return 'unevaluated' if grep { /^unevaluated / } @params;
	return join('|', sort map { s/: /=/r } @params);
}

# The tag on the line of the last "if" line, the level the request takes, or
# "none"; the "upstream" line must name the upstream of that tag

sub if_taken {
	my ($out, @lines) = @_;
	my @ifs = $out =~ /^if \S*:(\d+) (.*)$/mg;
	return 'unevaluated' if grep { /^unevaluated / } @ifs;
	my $taken = 'none';
	if (@ifs) {
		my $line = $lines[$ifs[-2] - 1] // '';
		$taken = $line =~ /# (\w+)$/ ? $1 : "line $ifs[-2] has no tag";
	}
	my ($upstream) = $out =~ m!^upstream \S+ http://(\S+)$!m;
	return "if $taken, upstream " . ($upstream // 'none')
		unless ($upstream // '') eq $taken;
	return $taken;
}

# The tag on the "limit_except" line when it applies, or "none", or "403" when
# allow and deny answer 403; the "upstream" line must name the upstream of
# that tag, and there is none after a 403

sub limit_taken {
	my ($out, @lines) = @_;
	my ($at, $applies) = $out =~ /^limit_except \S*:(\d+) \(.*\) (applies|not applied)$/m
		or return 'no limit_except line';
	my ($upstream) = $out =~ m!^upstream \S+ http://(\S+)$!m;
	if ($out =~ /^access (.*)$/m) {
		return $1 eq 'status=403' && !defined $upstream ? '403' : "access $1";
	}
	my $taken = 'none';
	if ($applies eq 'applies') {
		my $line = $lines[$at - 1] // '';
		$taken = $line =~ /# (\w+)$/ ? $1 : "line $at has no tag";
	}
	return "limit_except $taken, upstream " . ($upstream // 'none')
		unless ($upstream // '') eq $taken;
	return $taken;
}

# What answers the request: the last "rewrite" or "return" line when it does,
# as "STATUS LOCATION" or "STATUS TEXT", or the "upstream" and "uri" lines as
# "up=NAME uri=URI", or "500" after too many cycles

sub rewrite_said {
	my ($out) = @_;
	return '500' if $out =~ /^rewrite cycles status=500$/m;
	my @said = $out =~ /^((?:if|rewrite|return) .*)$/mg;
	return 'unevaluated' if grep { /^\S+ \S+ unevaluated / } @said;
	my $last = $said[-1] // '';
	return "$1 " . ($2 // '') if $last =~ /^return \S+ (\d+)(?: (.*))?$/;
	return ($2 eq 'permanent' ? '301' : '302') . " $1"
		if $last =~ /^rewrite \S+ \S+ -> (\S+) \((redirect|permanent)\)$/;
	my @upstreams = $out =~ m!^upstream \S+ (.*)$!mg;
	my @uris = $out =~ /^uri \S+ (.*)$/mg;
	return 'unevaluated' if grep { /^unevaluated\b/ } @upstreams, @uris;
	my ($up) = ($upstreams[-1] // '') =~ m!^http://([^/\s]+)!;
	return 'up=' . ($up // 'none') . ' uri=' . ($uris[-1] // 'none');
}

# The file the "file" lines say is served, as a path under the test's
# directory: the only one, or for a URI ending in "/" the first that exists.
# The "root" or "alias" line must name a line with that directive, and its
# path, up to a variable, must begin the file's

sub file_said {
	my ($t, $out, $uri, @lines) = @_;
	my $d = $t->testdir();
	my ($kind, $at, $root) = $out =~ /^(root|alias) (\S+) (.*)$/m
		or return 'no root or alias line';
	my @files = $out =~ /^file (.*)$/mg or return 'no file line';
	return 'unevaluated' if $files[0] eq 'unevaluated';
	if ($at ne 'default') {
		my ($n) = $at =~ /:(\d+)$/;
		my $line = $lines[($n // 0) - 1] // '';
		return "$kind $at: line has no $kind" unless $line =~ /^\s*\Q$kind\E\s/;
	}
	(my $begin = $root) =~ s/\$.*//s;
	return "$kind $root does not begin $_" for grep { index($_, $begin) != 0 } @files;
	(my $path = $uri) =~ s/\?.*//s;
	if ($path =~ m!/$!) {
		return 'no index line' unless $out =~ /^index /m;
		@files = grep { -e } @files;
	} elsif (@files > 1) {
		return 'more than one file line';
	}
	my $file = $files[0] // return 'none of the files exists';
	return $file =~ s!^\Q$d\E/!!r;
}

# The X-A, X-B and Host headers the "proxy_header" lines say are sent, as the
# recording server answers them; the request sends no other header than Host,
# which is not passed on

sub proxy_headers {
	my ($out) = @_;
	return 'none' unless $out =~ /^proxy_header /m;
	my @sent;
	for my $n (qw/X-A X-B Host/) {
		my ($u, $v) = $out =~ /^proxy_header \S+ (unevaluated )?\Q$n\E: (.*)$/mi;
		return 'unevaluated' if $u;
		push @sent, "$n=" . ($v // '');
	}
	return join('|', @sent);
}

###############################################################################
