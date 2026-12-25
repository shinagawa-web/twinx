#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite symlink/);

my $locations = <<'END';
        location /off/ {
            alias %%TESTDIR%%/d/;
        }

        location /on/ {
            alias %%TESTDIR%%/d/;
            disable_symlinks on;
        }

        location /owner/ {
            alias %%TESTDIR%%/d/;
            disable_symlinks if_not_owner;
        }

        location /from/ {
            alias %%TESTDIR%%/linked/;
            disable_symlinks on from=%%TESTDIR%%/linked;
        }

        location /whole/ {
            alias %%TESTDIR%%/linked/;
            disable_symlinks on;
        }

        location /d/ {
            disable_symlinks on;
            try_files $uri $uri/ /fallback;
        }

        location /fallback {
            return 200 fallback;
        }
END

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

$locations    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        open_file_cache         max=100;
        open_file_cache_valid   1h;
        open_file_cache_errors  on;

$locations    }
}

END

my $d = $t->testdir();
mkdir "$d/d";
$t->write_file('d/file', 'plain');
$t->write_file('d/index.html', 'index');
$t->write_file('d/swapped', 'before');
$t->write_file('other', 'other');
symlink 'file', "$d/d/link";
symlink '/', "$d/d/root";
symlink 'd', "$d/linked";

my @cases = (
	'/off/link', 200, 'plain',
	'/on/file', 200, 'plain',
	'/on/', 200, 'index',
	'/on/link', 403, undef,
	'/on/none', 404, undef,
	'/owner/file', 200, 'plain',
	'/owner/', 200, 'index',
	'/owner/link', 200, 'plain',
	'/from/file', 200, 'plain',
	'/from/', 200, 'index',
	'/from/link', 403, undef,
	'/whole/file', 404, undef,
	'/d/file', 200, 'plain',
	'/d/', 200, 'index',
	'/d/link', 200, 'fallback',
	'/off/link', 200, 'plain',
);

my $foreign = (stat '/')[4] != $>;

$t->plan(4 * @cases / 3 + 6);
$t->run();

for my $port (8080, 8081) {
	for my $round (1, 2) {
		for (my $i = 0; $i < @cases; $i += 3) {
			my ($uri, $status, $body) = @cases[$i .. $i + 2];
			is(answer($port, $uri, defined $body),
				join(' ', $status, $body // ()), "$port $uri, $round");
		}
	}

	SKIP: {
		skip 'no file of another owner', 1 unless $foreign;
		is(answer($port, '/owner/root/etc/passwd', 0), 403,
			"$port link to another owner");
	}

	is(answer($port, '/on/swapped', 1), '200 before', "$port before");
}

unlink "$d/d/swapped";
symlink '../other', "$d/d/swapped";

is(answer(8080, '/on/swapped', 0), 403, 'link in place of a file');
is(answer(8081, '/on/swapped', 1), '200 before', 'valid entry of the cache');

sub answer {
	my ($port, $uri, $with_body) = @_;
	my $r = http_get($uri, PeerAddr => '127.0.0.1:' . port($port)) // '';
	my ($status) = $r =~ m!^HTTP/1\.1 (\d+)!;
	my ($body) = $r =~ /\x0d\x0a\x0d\x0a(.*)/s;
	return join ' ', $status // 'none', $with_body ? $body // '' : ();
}
