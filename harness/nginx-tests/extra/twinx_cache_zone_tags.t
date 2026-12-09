#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use POSIX qw/ WNOHANG /;

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi cache/);

my $used = 'emerg the shared memory zone "Z" is already declared for a different use';

my @texts = (
	'proxy_cache naming a fastcgi_cache_path zone'
		=> 'events { } http { %%TEST_GLOBALS_HTTP%%'
		. ' fastcgi_cache_path c keys_zone=Z:1m;'
		. ' server { listen 127.0.0.1:8080; proxy_cache Z; } }',
	$used,
	'one name in proxy_cache_path and fastcgi_cache_path'
		=> 'events { } http { %%TEST_GLOBALS_HTTP%%'
		. ' proxy_cache_path c keys_zone=Z:1m;'
		. ' fastcgi_cache_path d keys_zone=Z:1m; }',
	$used,
	'proxy_cache before a fastcgi_cache_path of its name'
		=> 'events { } http { %%TEST_GLOBALS_HTTP%%'
		. ' proxy_cache Z; fastcgi_cache_path d keys_zone=Z:1m; }',
	$used,
	'proxy_cache and fastcgi_cache naming one zone without a path'
		=> 'events { } http { %%TEST_GLOBALS_HTTP%%'
		. ' server { listen 127.0.0.1:8080; proxy_cache Z; }'
		. ' server { listen 127.0.0.1:8081; fastcgi_cache Z; } }',
	$used,
);

$t->plan(@texts / 3 + 5);
$t->write_file('error.log', '');

while (my ($name, $conf, $text) = splice @texts, 0, 3) {
	is(said($t, $conf), $text, $name);
}

like(checked($t, 'events { } http { %%TEST_GLOBALS_HTTP%%'
	. ' proxy_cache_path c keys_zone=Z:1m;'
	. ' server { listen 127.0.0.1:8080; proxy_cache Z; } }'),
	qr/test is successful/, 'proxy_cache naming a proxy_cache_path zone');

my $err = checked($t, "events { }\nhttp { %%TEST_GLOBALS_HTTP%%\nserver {\nlisten 127.0.0.1:8080;\nproxy_cache Z;\n}\nserver {\nlisten 127.0.0.1:8081;\nscgi_cache Z;\n}\n}");
my @lines = split /\n/, $t->read_file('test.conf');
my ($second) = grep { $lines[$_ - 1] =~ /scgi_cache Z/ } 1 .. @lines;
like($err, qr/already declared for a different use in \S+test\.conf:$second\b/,
	'second cache directive of another module is the one refused');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path proxy keys_zone=P:1m;
    fastcgi_cache_path fastcgi keys_zone=F:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_cache $arg_z;
            proxy_cache_valid 1m;
            proxy_pass http://127.0.0.1:8081/b;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location /b {
            return 200 "backend\n";
        }
    }
}

EOF

$t->run();

like(http_get('/?z=P'), qr/^HTTP\/1\.1 200 .*backend/s, 'proxy_cache variable finds a proxy_cache_path zone');
like(http_get('/?z=F'), qr/^HTTP\/1\.1 500 /, 'proxy_cache variable does not find a fastcgi_cache_path zone');

$t->stop();

like($t->read_file('error.log'), qr/\[error\] .*cache "F" not found/, 'not found zone is logged');

sub said {
	my ($t, $conf) = @_;
	my $err = checked($t, $conf);
	return $err =~ /\[(emerg|warn)\] (?:\d+#\d+: )?(.*?)(?: in \S+:\d+)?$/m ? "$1 $2" : $err;
}

sub checked {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', "%%TEST_GLOBALS%%\n$conf\n");

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf', '-e', 'test.log', '-t')
			or POSIX::_exit(1);
	}

	for (1 .. 500) {
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";

	return $t->read_file('test.err');
}
