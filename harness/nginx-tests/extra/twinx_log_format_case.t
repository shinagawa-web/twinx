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

my $t = Test::Nginx->new()->has(qw/http stream stream_return/)->plan(11);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format Main first:$uri;
    log_format main second:$uri;
    log_format upper upper:$uri;
    log_format Combined own:$uri;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /exact {
            access_log %%TESTDIR%%/exact.log Main;
        }

        location /lower {
            access_log %%TESTDIR%%/lower.log main;
        }

        location /mixed {
            access_log %%TESTDIR%%/mixed.log mAIN;
        }

        location /upper {
            access_log %%TESTDIR%%/upper.log UPPER;
        }

        location /combined {
            access_log %%TESTDIR%%/combined.log Combined;
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format Main first:$status;
    log_format main second:$status;
    log_format upper upper:$status;

    server {
        listen      127.0.0.1:8081;
        return      lower;
        access_log  %%TESTDIR%%/s_lower.log main;
    }

    server {
        listen      127.0.0.1:8082;
        return      upper;
        access_log  %%TESTDIR%%/s_upper.log UPPER;
    }
}

EOF

$t->run();

http_get("/$_") for qw/exact lower mixed upper combined/;

is(stream('127.0.0.1:' . port(8081))->read(), 'lower', 'stream lower case');
is(stream('127.0.0.1:' . port(8082))->read(), 'upper', 'stream upper case');

$t->stop();

is($t->read_file('exact.log'), "first:/exact\n", 'same case');
is($t->read_file('lower.log'), "first:/lower\n", 'first of two names');
is($t->read_file('mixed.log'), "first:/mixed\n", 'mixed case');
is($t->read_file('upper.log'), "upper:/upper\n", 'upper case');
like($t->read_file('combined.log'), qr/"GET \/combined HTTP\/1\.0" 404 /,
	'combined comes first');
is($t->read_file('s_lower.log'), "first:200\n", 'stream first of two names');
is($t->read_file('s_upper.log'), "upper:200\n", 'stream upper case log');

like(refused($t, 'http', 'log_format main x; log_format main y;'),
	qr/duplicate "log_format" name "main" in /, 'duplicate in http');
like(refused($t, 'stream', 'log_format main x; log_format main y;'),
	qr/duplicate "log_format" name "main" in /, 'duplicate in stream');

sub refused {
	my ($t, $block, $lines) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf',
		"%%TEST_GLOBALS%%\nevents { }\n$block { $lines }\n");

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
