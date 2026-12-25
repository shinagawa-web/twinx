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

my $t = Test::Nginx->new()->has(qw/http/)->plan(33);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200;
        }
    }
}

END

my $d = $t->testdir();
my @at = ('-p', "$d/", '-e', 'other.log');
my @conf = (@at, '-c', 'nginx.conf');
my $ok = qr/configuration file \Q$d\E\/nginx\.conf test is successful$/m;

check($t, '-tq', [@conf, '-tq'], 0, qr/^$/);
check($t, '-qt', [@conf, '-qt'], 0, qr/^$/);
check($t, '-tc FILE', [@at, '-tc', 'nginx.conf'], 0, $ok);
check($t, '-cFILE', [@at, '-t', '-cnginx.conf'], 0, $ok);
check($t, '-tcFILE', [@at, '-tcnginx.conf'], 0, $ok);
check($t, '-pDIR', ["-p$d/", '-e', 'other.log', '-c', 'nginx.conf', '-t'],
	0, $ok);
check($t, '-gDIRECTIVES', [@conf, '-t', '-gunknown_joined;'], 1,
	qr/unknown directive "unknown_joined" in command line$/m);
check($t, '-vt', [@conf, '-vt'], 0, $ok);
check($t, '-', [@conf, '-', '-t'], 0, $ok);

check($t, '-sreload', ['-p', "$d/", '-ejoined.log', '-c', 'nginx.conf',
	'-sreload'], 1, qr/open\(\) "\Q$d\E\/nginx\.pid" failed \(2: /);
like($t->read_file('joined.log'), qr/nginx\.pid" failed/, '-eFILE, log file');

check($t, '-tx', [@conf, '-tx'], 1, qr/^\w+: invalid option: "x"$/m);
check($t, 'no dash', [@conf, 'tq'], 1, qr/^\w+: invalid option: "tq"$/m);
check($t, '-sfoo', [@conf, '-sfoo'], 1, qr/^\w+: invalid option: "-s foo"$/m);

check($t, '-tp alone', ['-tp'], 1,
	qr/^\w+: option "-p" requires directory name$/m);
check($t, '-tc alone', [@at, '-tc'], 1,
	qr/^\w+: option "-c" requires file name$/m);
check($t, '-te alone', ['-te'], 1,
	qr/^\w+: option "-e" requires file name$/m);

sub check {
	my ($t, $name, $args, $code, $message) = @_;

	unlink $t->testdir() . '/nginx.pid';

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', $t->testdir() . '/err';
		exec($Test::Nginx::NGINX, @$args) or POSIX::_exit(127);
	}

	waitpid($pid, 0);
	is($? >> 8, $code, "$name, exit code");
	like($t->read_file('err'), $message, "$name, message");
}
