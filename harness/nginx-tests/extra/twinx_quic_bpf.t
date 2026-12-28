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

my $t = Test::Nginx->new()->has(qw/http http_v3/)->has_daemon('openssl');

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

$t->plan(6);

is(start($t, 'quic_bpf on;', 'reuseport'), 'refused',
	'quic_bpf on with reuseport, no bpf privileges, refused');
my $log = $t->read_file('error.log');
like($log, qr/\[emerg\] .*ngx_quic_bpf_module failed to initialize, check limits/,
	'quic_bpf on with reuseport, no bpf privileges, emerg');
like($log, qr/\[alert\] .*failed to create BPF map \(\d+: /,
	'quic_bpf on with reuseport, no bpf privileges, alert');

is(start($t, 'quic_bpf on;', ''), 'accepted', 'quic_bpf on without reuseport');
is(start($t, 'quic_bpf off;', 'reuseport'), 'accepted',
	'quic_bpf off with reuseport');
is(check($t, 'quic_bpf on;', 'reuseport'), 0, 'quic_bpf on with reuseport, -t');

sub conf {
	my ($t, $main, $listen) = @_;

	$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;
worker_processes 2;
$main

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic $listen;
        server_name  localhost;
    }
}

END
}

sub check {
	my ($t, $main, $listen) = @_;

	conf($t, $main, $listen);
	return system("$Test::Nginx::NGINX -p $d/ -c nginx.conf -e test.log -t"
		. " >/dev/null 2>&1") >> 8;
}

sub start {
	my ($t, $main, $listen) = @_;

	conf($t, $main, $listen);
	unlink "$d/error.log";

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDERR, '>', '/dev/null';
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf', '-e', 'error.log')
			or POSIX::_exit(1);
	}

	for (1 .. 500) {
		return 'refused' if waitpid($pid, WNOHANG) != 0;
		last if -s "$d/nginx.pid";
		select undef, undef, undef, 0.01;
	}

	my $started = -s "$d/nginx.pid";

	for (1 .. 500) {
		kill 'TERM', $pid;
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";
	return $started ? 'accepted' : 'no pid file';
}
