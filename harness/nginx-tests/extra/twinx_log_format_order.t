#!/usr/bin/perl

use warnings;
use strict;

use POSIX ();
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http stream stream_return/)->plan(14);

$t->write_file('formats.conf', 'log_format m inc:$uri;');
$t->write_file('stream_formats.conf', 'log_format s inc:$status;');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    include formats.conf;
    log_format Early early:$uri;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /inc {
            access_log %%TESTDIR%%/inc.log M;
        }

        location /early {
            access_log %%TESTDIR%%/early.log early;
        }

        location /combined {
            access_log %%TESTDIR%%/combined.log combined;
        }
    }

    log_format early late:$uri;
    log_format Combined late:$uri;
}

stream {
    %%TEST_GLOBALS_STREAM%%

    include stream_formats.conf;

    server {
        listen      127.0.0.1:8081;
        return      s;
        access_log  %%TESTDIR%%/s.log S;
    }

    log_format t late:$status;
}

EOF

$t->run();

http_get("/$_") for qw/inc early combined/;

is(stream('127.0.0.1:' . port(8081))->read(), 's', 'stream format before');

$t->stop();

is($t->read_file('inc.log'), "inc:/inc\n", 'format from an include before');
is($t->read_file('early.log'), "early:/early\n", 'first format before');
like($t->read_file('combined.log'), qr/"GET \/combined HTTP\/1\.0" 404 /,
	'combined before a later Combined');
is($t->read_file('s.log'), "inc:200\n", 'stream format from an include');

my $listen = 'listen 127.0.0.1:' . port(8090) . ';';

like(refused($t, 'http', "server { $listen access_log a.log m; } "
	. 'log_format m x;'),
	qr/unknown log format "m" in /, 'format after server');
like(refused($t, 'http', "server { $listen location / { access_log a.log m; "
	. '} } log_format M x;'),
	qr/unknown log format "m" in /, 'format after location');
like(refused($t, 'http', "server { $listen location / { if (\$uri) { "
	. 'access_log a.log m; } } } log_format m x;'),
	qr/unknown log format "m" in /, 'format after if');
like(refused($t, 'http', 'access_log a.log m; log_format m x;'),
	qr/unknown log format "m" in /, 'format after http access_log');
like(refused($t, 'http', "server { $listen access_log a.log m; } "
	. 'include formats.conf;'),
	qr/unknown log format "m" in /, 'format in an include after');
like(refused($t, 'stream', "server { $listen return a; "
	. 'access_log a.log m; } log_format m x;'),
	qr/unknown log format "m" in /, 'stream format after server');
like(refused($t, 'stream', "server { $listen return a; "
	. 'access_log a.log m; } include stream_formats.conf; log_format m x;'),
	qr/unknown log format "m" in /, 'stream format after an include');

like(refused($t, 'http', "access_log b.log; log_format m x; server { $listen "
	. 'access_log a.log M; } log_format M y;'),
	qr/test is successful/, 'first match before');
like(refused($t, 'stream', "log_format m x; server { $listen return a; "
	. 'access_log a.log M; } log_format M y;'),
	qr/test is successful/, 'stream first match before');

sub refused {
	my ($t, $block, $lines) = @_;
	my $d = $t->testdir();

	my $globals = $block eq 'http'
		? '%%TEST_GLOBALS_HTTP%%' : '%%TEST_GLOBALS_STREAM%%';

	$t->write_file_expand('test.conf',
		"%%TEST_GLOBALS%%\nevents { }\n$block {\n$globals\n$lines }\n");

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
