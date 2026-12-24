#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Socket qw/ SOL_SOCKET SO_LINGER /;
use Time::HiRes qw/ sleep time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/stream stream_return stream_ssl_preread/)->plan(9);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format  test  "$remote_port $status $bytes_received $bytes_sent $session_time";
    access_log  %%TESTDIR%%/access.log test;
    error_log   %%TESTDIR%%/preread.log info;

    ssl_preread      on;
    preread_timeout  8s;

    server {
        listen  127.0.0.1:8080;
        return  answered;
    }
}

EOF

$t->run();

my $part = pack('C*', 0x16, 3, 1, 0, 200, 1);
my $whole = pack('C*', 0x16, 3, 1, 0, 4, 2, 0, 0, 0);

my %ports;
$ports{shutdown} = client($part, 'shutdown');
$ports{close} = client($part, 'close');
$ports{reset} = client($part, 'reset');
$ports{silent} = client('', 'reset');
$ports{whole} = client($whole, 'shutdown');

for (1 .. 30) {
	last if lines($t) >= 5;
	sleep(0.1);
}

for my $name (qw/shutdown close reset silent/) {
	like(logged($t, $name), qr/^\d+ 200 0 0 [01]\.\d+$/, "$name ends at once");
}

like(logged($t, 'whole'), qr/^\d+ 200 0 8 /, 'whole hello answered');

my $log = $t->read_file('preread.log');
my $failed = qr/\[info\] .*recv\(\) failed \(104: Connection reset by peer\)/;

like($log, qr/$failed while prereading client data, client: 127\.0\.0\.1, /,
	'reset without data logged');
unlike($log, qr/\[error\]/, 'no error logged');
unlike($log, qr/preread buffer full/, 'buffer not full');
is(scalar(lines($t)), 5, 'one line for each session');

sub client {
	my ($data, $end) = @_;

	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080)
	)
		or die "Can't connect: $!\n";

	my $port = $s->sockport();

	$s->syswrite($data) if length $data;
	sleep(0.1);

	if ($end eq 'shutdown') {
		$s->shutdown(1);
		IO::Select->new($s)->can_read(3);
		return $port;
	}

	setsockopt($s, SOL_SOCKET, SO_LINGER, pack('ii', 1, 0))
		if $end eq 'reset';
	close $s;

	return $port;
}

sub lines {
	my ($t) = @_;
	return split /\n/, $t->read_file('access.log');
}

sub logged {
	my ($t, $name) = @_;
	my ($line) = grep { /^$ports{$name} / } lines($t);
	return $line // '';
}
