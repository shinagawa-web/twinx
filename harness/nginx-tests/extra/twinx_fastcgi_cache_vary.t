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

my $t = Test::Nginx->new()->has(qw/http fastcgi cache/)->plan(22)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    fastcgi_cache_path   %%TESTDIR%%/cache  keys_zone=NAME:1m;
    fastcgi_cache        NAME;
    fastcgi_cache_key    $uri;
    fastcgi_cache_valid  1m;

    fastcgi_param  REQUEST_URI  $request_uri;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-Status $upstream_cache_status;

        location / {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /bypass/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_bypass $arg_bypass;
        }

        location /ignore/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_ignore_headers Vary;
        }

        location /background/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_valid 1s;
            fastcgi_cache_use_stale updating;
            fastcgi_cache_background_update on;
        }

        location /revalidate/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_valid 1s;
            fastcgi_cache_revalidate on;
        }
    }
}

EOF

$t->run_daemon(\&fastcgi_daemon, port(8081));
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

is(get('/lang', 'en'), 'MISS en 1', 'first language');
is(get('/lang', 'fr'), 'MISS fr 2', 'second language');
is(get('/lang', 'en'), 'HIT en 1', 'first language cached');
is(get('/lang', 'fr'), 'HIT fr 2', 'second language cached');

is(get('/star', 'en'), 'MISS en 1', 'any');
is(get('/star', 'en'), 'MISS en 2', 'any not cached');

is(get('/long', 'en'), 'MISS en 1', 'long');
is(get('/long', 'en'), 'MISS en 2', 'long not cached');

is(get('/ignore/lang', 'en'), 'MISS en 1', 'ignored');
is(get('/ignore/lang', 'fr'), 'HIT en 1', 'ignored, one entry');
is(get('/ignore/star', 'en'), 'MISS en 1', 'ignored any');
is(get('/ignore/star', 'fr'), 'HIT en 1', 'ignored any, one entry');

get('/bypass/lang', 'en');
get('/bypass/lang', 'fr');
is(get('/bypass/lang?bypass=1', 'fr'), 'BYPASS fr 3', 'bypass');
is(get('/bypass/lang', 'fr'), 'HIT fr 3', 'bypass, cached');

for my $uri ('/background/lang', '/revalidate/lang') {
	get($uri, 'en');
	get($uri, 'fr');
}

select undef, undef, undef, 2.1;

is(get('/background/lang', 'fr'), 'STALE fr 2', 'background update');
is(get('/revalidate/lang', 'fr'), 'REVALIDATED fr 2', 'revalidated');
is(get('/revalidate/lang', 'fr'), 'HIT fr 2', 'revalidated, cached');
is(get('/revalidate/lang', 'en'), 'REVALIDATED en 1',
	'revalidated, other variant');
is(get('/revalidate/lang', 'en'), 'HIT en 1',
	'revalidated, other variant cached');

is(get('/background/lang', 'fr'), 'HIT fr 3', 'background update, cached');
is(get('/background/lang', 'en'), 'STALE en 1',
	'background update, other variant');
select undef, undef, undef, 0.2;
is(get('/background/lang', 'en'), 'HIT en 4',
	'background update, other variant cached');

sub get {
	my ($uri, $lang) = @_;
	my $r = http(<<EOF);
GET $uri HTTP/1.0
Host: localhost
Accept-Language: $lang

EOF
	my ($status) = $r =~ /^X-Status: (\w+)/m;
	my ($body) = $r =~ /\x0d\x0a\x0d\x0a(.*)/s;
	return join ' ', $status || 'none', defined $body ? $body : '';
}

sub fastcgi_daemon {
	my ($port) = @_;
	my $socket = FCGI::OpenSocket("127.0.0.1:$port", 5);
	my $request = FCGI::Request(\*STDIN, \*STDOUT, \*STDERR, \%ENV,
		$socket);

	my %count;
	my $long = join ', ', 'Accept-Language', 'X-' . 'a' x 181;

	while ($request->Accept() >= 0) {
		my ($uri) = $ENV{REQUEST_URI} =~ /^([^?]+)/;
		my $lang = $ENV{HTTP_ACCEPT_LANGUAGE};
		my $vary = $uri =~ /star/ ? '*'
			: $uri =~ /long/ ? $long : 'Accept-Language';

		if ($ENV{HTTP_IF_NONE_MATCH}) {
			print "Status: 304\x0d\x0aVary: $vary\x0d\x0a\x0d\x0a";
			next;
		}

		$count{$uri}++;
		print "Content-Type: text/plain\x0d\x0aVary: $vary\x0d\x0a"
			. "ETag: \"$lang\"\x0d\x0a\x0d\x0a$lang $count{$uri}";
	}

	FCGI::CloseSocket($socket);
}
