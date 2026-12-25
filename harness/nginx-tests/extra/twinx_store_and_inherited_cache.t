#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

eval { require FCGI; };
plan(skip_all => 'FCGI not installed') if $@;
plan(skip_all => 'win32') if $^O eq 'MSWin32';

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi cache rewrite/)
	->plan(14)->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path     %%TESTDIR%%/cp  keys_zone=P:1m;
    proxy_cache_key      $uri;
    proxy_cache_valid    1h;

    fastcgi_cache_path   %%TESTDIR%%/cf  keys_zone=F:1m;
    fastcgi_cache_key    $uri;
    fastcgi_cache_valid  1h;

    add_header  X-Cache  "[$upstream_cache_status]";

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        proxy_cache    P;
        fastcgi_cache  F;

        location /proxy/stored {
            proxy_pass http://127.0.0.1:8082;
            proxy_store on;
            root %%TESTDIR%%/files;
        }

        location /proxy/cached {
            proxy_pass http://127.0.0.1:8082;
        }

        location /fastcgi/stored {
            fastcgi_pass 127.0.0.1:8083;
            fastcgi_store on;
            root %%TESTDIR%%/files;
        }

        location /fastcgi/cached {
            fastcgi_pass 127.0.0.1:8083;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        proxy_store    %%TESTDIR%%/files$uri;
        fastcgi_store  %%TESTDIR%%/files$uri;

        location /proxy/ {
            proxy_pass http://127.0.0.1:8082;
            proxy_cache P;
        }

        location /fastcgi/ {
            fastcgi_pass 127.0.0.1:8083;
            fastcgi_cache F;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / {
            return 200 "answer";
        }
    }
}

EOF

$t->run_daemon(\&fastcgi_daemon, port(8083));
$t->run()->waitforsocket('127.0.0.1:' . port(8083));

for my $module (qw/ proxy fastcgi /) {
	is(get("/$module/cached"), '[MISS] answer', "$module inherited cache");
	is(get("/$module/cached"), '[HIT] answer', "$module inherited cache hit");
	is(get("/$module/stored"), 'answer', "$module store");
	is(get("/$module/stored"), 'answer', "$module store not cached");
	is(stored($t, "$module/stored"), 'answer', "$module stored file");
}

is(get('/proxy/inner', 8081), '[MISS] answer', 'proxy cache over store');
is(get('/fastcgi/inner', 8081), '[MISS] answer', 'fastcgi cache over store');

$t->stop();

ok(!-e $t->testdir() . '/files/proxy/inner', 'proxy inherited store off');
ok(!-e $t->testdir() . '/files/fastcgi/inner', 'fastcgi inherited store off');

sub get {
	my ($uri, $port) = @_;
	my $r = http_get($uri, PeerAddr => '127.0.0.1:' . port($port || 8080));
	my ($cache) = $r =~ /^X-Cache: (\[\w+\])/m;
	my ($body) = $r =~ /\x0d\x0a\x0d\x0a(.*)/s;
	return join ' ', grep { defined } $cache, $body;
}

sub stored {
	my ($t, $name) = @_;
	my $path = $t->testdir() . "/files/$name";
	for (1 .. 50) {
		last if -s $path;
		select undef, undef, undef, 0.1;
	}
	return -e $path ? $t->read_file("files/$name") : 'no file';
}

sub fastcgi_daemon {
	my ($port) = @_;
	my $socket = FCGI::OpenSocket("127.0.0.1:$port", 5);
	my $request = FCGI::Request(\*STDIN, \*STDOUT, \*STDERR, \%ENV,
		$socket);

	while ($request->Accept() >= 0) {
		print "Content-Type: text/plain\x0d\x0a\x0d\x0aanswer";
	}

	FCGI::CloseSocket($socket);
}
