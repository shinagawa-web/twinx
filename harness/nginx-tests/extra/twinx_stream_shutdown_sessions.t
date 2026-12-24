#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use POSIX qw/ WNOHANG /;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/stream/)->plan(11);

my $conf = <<'EOF';

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format  sessions  "$pid $status $bytes_received $bytes_sent";
    access_log  %%TESTDIR%%/sessions.log  sessions;

    server {
        listen      127.0.0.1:8080;
        proxy_pass  127.0.0.1:8081;
    }
}

EOF

$t->write_file_expand('nginx.conf', $conf);

my $backend = IO::Socket::INET->new(
	Proto => 'tcp',
	LocalAddr => '127.0.0.1:' . port(8081),
	Listen => 5,
	Reuse => 1
)
	or die "Can't create listening socket: $!\n";

$t->run();

my @old = session();
is(exchange(@old, 'one', 'two'), 'one two', 'session before reload');

$t->write_file_expand('nginx.conf',
	"worker_shutdown_timeout 1500ms;\n" . $conf);
$t->reload();

is(exchange(@old, 'three', 'four'), 'three four', 'session after reload');
is(sessions(0), '', 'open session not logged');

my @new = session();
is(exchange(@new, 'five', 'six'), 'five six', 'new session after reload');

close $old[0];
is(receive($old[1]), 'EOF', 'old session closed');
like(sessions(1), qr/^\d+ 200 8 7\n$/, 'old session logged');

my $master = $t->read_file('nginx.pid');
chomp $master;

my $start = time();
kill 'QUIT', $master;
select undef, undef, undef, 0.3;

is(exchange(@new, 'seven', 'eight'), 'seven eight', 'session after quit');
is(receive($new[0]), 'EOF', 'session closed by worker_shutdown_timeout');
cmp_ok(time() - $start, '>', 1.2, 'session closed when the time has passed');

my $exited;
for (1 .. 100) {
	last if $exited = waitpid($master, WNOHANG) != 0;
	select undef, undef, undef, 0.05;
}

$t->{_started} = 0 if $exited;

ok($exited, 'exit after worker_shutdown_timeout');
like(sessions(2), qr/^\d+ 200 8 7\n\d+ 200 9 8\n$/, 'cut session logged');

sub session {
	my $client = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080)
	)
		or die "Can't connect: $!\n";
	IO::Select->new($backend)->can_read(5) or die "No connection\n";
	return ($client, scalar $backend->accept());
}

sub exchange {
	my ($client, $upstream, $there, $back) = @_;
	syswrite $client, $there;
	my $got = receive($upstream);
	syswrite $upstream, $back;
	return "$got " . receive($client);
}

sub receive {
	my ($s) = @_;
	IO::Select->new($s)->can_read(5) or return 'timeout';
	my $n = sysread $s, my $data, 1024;
	return !defined $n ? "error $!" : $n ? $data : 'EOF';
}

sub sessions {
	my ($count) = @_;
	my $log = '';
	for (1 .. 50) {
		$log = $t->read_file('sessions.log');
		last if ($log =~ tr/\n//) >= $count;
		select undef, undef, undef, 0.05;
	}
	return $log;
}
