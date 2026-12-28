#!/usr/bin/perl

use warnings;
use strict;

use POSIX ();
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http http_ssl proxy grpc uwsgi memcached rewrite gzip/)
	->has(qw/upstream_keepalive limit_req limit_conn/)
	->has(qw/stream stream_ssl/);

my $peer = 'server 127.0.0.1:8081';
my $zone = 'limit_req_zone $uri zone=z:1m rate=5r/s;';

my @cases = (
	['http', "upstream u { $peer weight=+5; }", 'invalid parameter "weight=+5"'],
	['http', "upstream u { $peer max_fails=+1; }",
		'invalid parameter "max_fails=+1"'],
	['http', "upstream u { $peer max_conns=+1; }",
		'invalid parameter "max_conns=+1"'],
	['http', "upstream u { $peer; keepalive +5; }",
		'invalid value "+5" in "keepalive" directive'],
	['http', 'server { return +200; }', 'invalid return code "+200"'],
	['http', 'server { return +200 text; }', 'invalid return code "+200"'],
	['http', 'server { location / { try_files /x =+404; } }',
		'invalid code "=+404"'],
	['http', 'error_page 404 =+200 /x;', 'invalid value "=+200"'],
	['http', 'access_log a.log combined gzip=+5;',
		'invalid compression level "+5"'],
	['http', 'open_log_file_cache max=+5;',
		'invalid "open_log_file_cache" parameter "max=+5"'],
	['http', 'open_log_file_cache max=5 min_uses=+5;',
		'invalid "open_log_file_cache" parameter "min_uses=+5"'],
	['http', 'limit_req_zone $uri zone=z:1m rate=+5r/s;',
		'invalid rate "rate=+5r/s"'],
	['http', "$zone limit_req zone=z burst=+5;",
		'invalid burst value "burst=+5"'],
	['http', "$zone limit_req zone=z burst=9 delay=+5;",
		'invalid delay value "delay=+5"'],
	(map { ['http', "$_;", '"' . (split)[0] . '" directive invalid number'] }
		'limit_req_status +503', 'limit_conn_status +503',
		'ssl_verify_depth +2', 'proxy_ssl_verify_depth +2',
		'grpc_ssl_verify_depth +2', 'uwsgi_ssl_verify_depth +2',
		'uwsgi_modifier1 +5', 'uwsgi_modifier2 +5',
		'memcached_gzip_flag +5'),
	['http', 'uwsgi_modifier1 256;', 'value must be between 0 and 255'],
	['stream', "upstream u { $peer weight=+5; }",
		'invalid parameter "weight=+5"'],
	['stream', "upstream u { $peer max_fails=+5; }",
		'invalid parameter "max_fails=+5"'],
	['stream', "upstream u { $peer max_conns=+5; }",
		'invalid parameter "max_conns=+5"'],
	(map { ['stream', "$_;", '"' . (split)[0] . '" directive invalid number'] }
		'ssl_verify_depth +2', 'proxy_ssl_verify_depth +2'),
);

$t->plan(@cases + 2);

foreach my $case (@cases) {
	my ($block, $line, $message) = @$case;
	like(said($t, $block, $line),
		qr/\[emerg\] (?:\d+#\d+: )?\Q$message\E in \S+\/test\.conf:3$/m,
		"$block $line");
}

like(said($t, 'http', "upstream u { $peer weight=5 max_fails=1 max_conns=1; "
	. 'keepalive 5; } '
	. "$zone limit_req zone=z burst=9 delay=5; "
	. 'limit_req_status 503; limit_conn_status 503; '
	. 'error_page 404 =200 /x; access_log a.log combined gzip=5; '
	. 'open_log_file_cache max=5 min_uses=5; '
	. 'ssl_verify_depth 2; proxy_ssl_verify_depth 2; '
	. 'uwsgi_modifier1 255; uwsgi_modifier2 5; memcached_gzip_flag 5; '
	. 'server { listen 127.0.0.1:8080; return 200; '
	. 'location / { try_files /x =404; } }'),
	qr/test is successful/, 'http without a sign');
like(said($t, 'stream', "upstream u { $peer weight=5 max_fails=5 max_conns=5; } "
	. 'ssl_verify_depth 2; proxy_ssl_verify_depth 2;'),
	qr/test is successful/, 'stream without a sign');

sub said {
	my ($t, $block, $line) = @_;
	my $d = $t->testdir();
	my $globals = $block eq 'http' ? '%%TEST_GLOBALS_HTTP%%' : '';

	$t->write_file_expand('test.conf', "events { }\n"
		. "$block {\n"
		. "$line\n"
		. "$globals\n"
		. "}\n"
		. "%%TEST_GLOBALS%%\n");

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf',
			'-e', 'test.log', '-t')
			or POSIX::_exit(1);
	}

	waitpid($pid, 0);
	return $t->read_file('test.err');
}
