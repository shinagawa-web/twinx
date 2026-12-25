#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy cache rewrite/);

my @passes = (
	[ 'http://127.0.0.2:80', '127.0.0.2' ],
	[ 'https://127.0.0.2:443', '127.0.0.2' ],
	[ 'http://127.0.0.2:443', '127.0.0.2:443' ],
	[ 'https://127.0.0.2:80', '127.0.0.2:80' ],
	[ 'http://[::1]:80', '[::1]' ],
	[ 'https://[::1]:443', '[::1]' ],
	[ 'http://127.0.0.2:' . port(8082), '127.0.0.2:' . port(8082) ],
);

$t->write_file_expand('nginx.conf', <<'EOC' . locations(@passes) . "    }\n}\n");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    upstream 127.0.0.3 {
        server 127.0.0.1:8081;
    }

    add_header X-Host "[$proxy_host]" always;

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 "SEE-THIS";
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /cached {
            set $to http://127.0.0.3$arg_port;
            proxy_pass $to/key;
            proxy_cache one;
            proxy_cache_valid 200 1h;
            add_header X-Cache $upstream_cache_status;
        }

EOC

$t->run()->plan(2 * @passes + 3);

for my $i (0 .. $#passes) {
	my ($url, $host) = @{$passes[$i]};
	(my $name = $url) =~ s/:\d{4,}$/:port/;

	like(http_get("/fixed$i"), qr/^X-Host: \[\Q$host\E\]\x0d$/m, "fixed $name");
	like(http_get("/var$i"), qr/^X-Host: \[\Q$host\E\]\x0d$/m, "variable $name");
}

like(http_get('/cached'), qr/^X-Cache: MISS/m, 'cached without a port');
like(http_get('/cached?port=:80'), qr/^X-Cache: HIT/m, 'same key with port 80');
unlike(http_get('/cached?port=:443'), qr/^X-Cache: HIT/m, 'another key with port 443');

sub locations {
	my @passes = @_;
	return join '', map {
		my $url = $passes[$_][0];
		my $log = $url =~ /\[/ ? 'error_log /dev/null;' : '';
		"        location = /fixed$_ { $log proxy_pass $url; }\n"
		. "        location = /var$_ { $log set \$to $url; proxy_pass \$to; }\n"
	} 0 .. $#passes;
}
