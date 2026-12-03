#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: "twinx explain" against
# nginx. Written by scripts/twinx-explain-t.py; do not edit by hand.
# Each case is a configuration and a request. In the server and location
# cases every server adds the header "X-S: sN" and every location returns
# "lN", so on nginx the answer to the request shows which server and location
# took it. On twinx each case runs "twinx explain" and maps the FILE:LINE it
# names to the tag on that line. The headers cases compare the "X-*" headers
# of the answer with explain's "header" lines; the uri cases compare the URI a
# recording server on port 8082 got with explain's "uri" line. Both are
# compared with what the case expects, in each column the case gives.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @columns = qw/server location headers uri proxy_headers/;

# each: a name, the port, the Host header, the URI, the expected value of
# each column, and the http block's contents

my @cases = (
	['server: exact name', '8080', 'a.example', '/', {server => 's1', location => 'l1'},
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
	['server: exact name, other case', '8080', 'A.Example', '/', {server => 's1', location => 'l1'},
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
	['server: exact name, trailing dot', '8080', 'a.example.', '/', {server => 's1', location => 'l1'},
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
	['server: wildcard in front', '8080', 'x.w.example', '/', {server => 's2', location => 'l2'},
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
	['server: wildcard at the back', '8080', 'www.b.org', '/', {server => 's3', location => 'l3'},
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
	['server: exact before wildcard', '8080', 'a.w.example', '/', {server => 's3', location => 'l3'},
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
	['server: front wildcard before back', '8080', 'www.b.w.example', '/', {server => 's2', location => 'l2'},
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
	['server: regex', '8080', 'r12.example', '/', {server => 's4', location => 'l4'},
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
	['server: no match, first is default', '8080', 'none.example', '/', {server => 's1', location => 'l1'},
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
	['server: port', '8081', 'a.example', '/', {server => 's5', location => 'l5'},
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
	['server: no match, default_server', '8081', 'r12.example', '/', {server => 's6', location => 'l6'},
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
	['location: prefix /', '8080', 'a.example', '/a', {server => 's1', location => 'l1'},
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
	['location: exact', '8080', 'a.example', '/x', {server => 's1', location => 'l2'},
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
	['location: exact, not longer', '8080', 'a.example', '/x/', {server => 's1', location => 'l1'},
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
	['location: longest prefix', '8080', 'a.example', '/p/a', {server => 's1', location => 'l3'},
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
	['location: longest prefix, deeper', '8080', 'a.example', '/p/q/a', {server => 's1', location => 'l4'},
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
	['location: ^~ stops regexes', '8080', 'a.example', '/n/a.txt', {server => 's1', location => 'l5'},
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
	['location: regex before prefix', '8080', 'a.example', '/p/a.txt', {server => 's1', location => 'l6'},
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
	['location: first matching regex', '8080', 'a.example', '/p/a.TXT', {server => 's1', location => 'l7'},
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
	['location: nested regex', '8080', 'a.example', '/o/a.php', {server => 's1', location => 'l9'},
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
	['location: nested, outer prefix', '8080', 'a.example', '/o/a', {server => 's1', location => 'l8'},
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
	['location: nested regex, outside', '8080', 'a.example', '/y/a.php', {server => 's1', location => 'l1'},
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
	['location: normalized URI', '8080', 'a.example', '/%70/./q//a', {server => 's1', location => 'l4'},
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
	['location: normalized dot-dot', '8080', 'a.example', '/p/../x', {server => 's1', location => 'l2'},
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
	['location: none', '8080', 'a.example', '/y', {server => 's1', location => 'none'},
		<<'END'],
    server { add_header X-S s1 always; # s1
        listen 127.0.0.1:%%PORT_8080%%;
        server_name a.example;
        location = /x { return 200 "l1"; # l1
        }
    }
END
	['headers: from http', '8080', 'a.example', '/', {headers => 'X-H: http'},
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
	['headers: location\'s own drop http\'s', '8080', 'a.example', '/own/', {headers => 'X-L: own'},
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
	['headers: always and not', '8080', 'a.example', '/always/', {headers => 'X-A: a; X-B: b'},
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
	['headers: variables', '8080', 'a.example', '/var/a', {headers => 'X-Host: a.example; X-Uri: /var/a'},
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
	['headers: merge with http', '8080', 'a.example', '/merge/', {headers => 'X-H: http; X-L: merged'},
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
	['headers: server\'s own drop http\'s', '8080', 'b.example', '/', {headers => 'X-S: b'},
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
	['headers: location\'s own drop server\'s', '8080', 'b.example', '/own/', {headers => 'X-L: own'},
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
	['headers: merge with server', '8080', 'b.example', '/merge/', {headers => 'X-L: merged; X-S: b'},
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
	['headers: merge at server and location', '8080', 'c.example', '/', {headers => 'X-H: http; X-L: c; X-S: c'},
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
	['headers: inherit off', '8080', 'c.example', '/off/', {headers => ''},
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
	['uri: no URI part', '8080', 'a.example', '/np/a', {uri => '/np/a'},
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
	['uri: no URI part, not normalized', '8080', 'a.example', '/np/./a//b', {uri => '/np/./a//b'},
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
	['uri: URI part with trailing slash', '8080', 'a.example', '/api/x/y', {uri => '/v1/x/y'},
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
	['uri: URI part without trailing slash', '8080', 'a.example', '/bare/x', {uri => '/v2x'},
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
	['uri: /apix against location /api', '8080', 'a.example', '/apix', {uri => '/xx'},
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
	['uri: query string', '8080', 'a.example', '/api/x?q=1&r=2', {uri => '/v1/x?q=1&r=2'},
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
	['uri: no URI part, query string', '8080', 'a.example', '/np/a?q=1', {uri => '/np/a?q=1'},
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
	['uri: variable', '8080', 'a.example', '/var/a', {uri => '/w/var/a'},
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
	['uri: argument variable', '8080', 'a.example', '/arg/?p=z', {uri => '/a/z'},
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
	['uri: regex capture', '8080', 'a.example', '/re/a/b', {uri => '/cap/a/b'},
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
	['proxy_headers: default Host, from http', '8080', 'a.example', '/default/', {proxy_headers => 'X-A=http|X-B=|Host=127.0.0.1:%%PORT_8082%%'},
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
	['proxy_headers: Host $host, location\'s own drop http\'s', '8080', 'a.example', '/host/', {proxy_headers => 'X-A=|X-B=|Host=a.example'},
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
	['proxy_headers: variables', '8080', 'a.example', '/own/x?a=1', {proxy_headers => 'X-A=|X-B=/own/x 1|Host=127.0.0.1:%%PORT_8082%%'},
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
	['proxy_headers: empty value', '8080', 'a.example', '/empty/', {proxy_headers => 'X-A=|X-B=b|Host=127.0.0.1:%%PORT_8082%%'},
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
	['proxy_headers: upstream name as Host', '8080', 'a.example', '/name/', {proxy_headers => 'X-A=http|X-B=|Host=u'},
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
	['proxy_headers: $proxy_host', '8080', 'a.example', '/proxy_host/', {proxy_headers => 'X-A=|X-B=u|Host=u'},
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
	['proxy_headers: server\'s own drop http\'s', '8080', 'b.example', '/', {proxy_headers => 'X-A=|X-B=server|Host=127.0.0.1:%%PORT_8082%%'},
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
);

my $t = Test::Nginx->new()->has(qw/http rewrite proxy/)
	->plan(eval { my $n = 0; $n += keys %{$_->[4]} for @cases; $n });

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

my %right = map { $_ => 0 } @columns;
my %all = map { $_ => 0 } @columns;
my %unevaluated = map { $_ => 0 } @columns;

for my $case (@cases) {
	my ($name, $port, $host, $uri, $expected, $conf) = @$case;
	$t->stop() unless $twinx;
	$t->write_file_expand('nginx.conf', conf($conf));
	my %got;
	if ($twinx) {
		%got = twinx_explain($t, $port, $host, $uri);
	} else {
		eval { $t->run(); };
		%got = nginx_answer($port, $host, $uri);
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
	my ($port, $host, $uri) = @_;
	my $r = http(<<"EOF", PeerAddr => '127.0.0.1:' . port($port));
GET $uri HTTP/1.0
Host: $host

EOF
	return map { $_ => 'no answer' } @columns
		unless defined $r && $r =~ /^(.*?)\x0d\x0a\x0d\x0a(.*)$/s;
	my ($head, $body) = ($1, $2);
	my ($server) = $head =~ /^X-S: (\S+)/mi;
	my @headers = $head =~ /^(X-[^:]+: .*?)\x0d?$/mg;
	return (
		server => $server // 'none',
		location => $body =~ /^(l\d+)$/ ? $1 : 'none',
		headers => join('; ', sort @headers),
		uri => $body =~ m!^(/.*)$!s ? $1 : 'none',
		proxy_headers => $body =~ /^(X-A=.*)$/s ? $1 : 'none',
	);
}

# READERS: each column's value on twinx, from "twinx explain": the tag on the
# line each of its lines names

sub twinx_explain {
	my ($t, $port, $host, $uri) = @_;
	my $d = $t->testdir();
	my $url = 'http://127.0.0.1:' . port($port) . $uri;
	my $out = `cd $d && $Test::Nginx::NGINX explain $d/nginx.conf GET '$url' -H 'Host: $host' 2>&1`;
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
	}
	return %got;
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
