#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Select;
use IO::Socket::UNIX;
use Socket qw/ SOCK_DGRAM SOCK_STREAM /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite stream stream_return unix/)->plan(15);

my $d = $t->testdir();
my %listen = (
	http => "listen unix:$d/http.sock;",
	stream => "listen unix:$d/stream.sock;",
	udp => "listen unix:$d/udp.sock udp;",
);
my @names = sort keys %listen;

$t->write_file_expand('nginx.conf', conf($d, 'one', %listen));
$t->run();

reload($t, conf($d, 'two'), 'two');
ok(!-e "$d/$_.sock", "$_ file is gone") for @names;
like(answer($d, 'kept'), qr/two/, 'the one that stayed answers');

reload($t, conf($d, 'three', %listen), 'three');
like(answer($d, $_), qr/three/, "$_ answers again") for @names;
like(answer($d, 'kept'), qr/three/, 'the one that stayed answers again');

reload($t, conf($d, 'four', %listen), 'four');
ok(-e "$d/http.sock" && -e "$d/udp.sock", 'files of kept listeners stay');
like(answer($d, 'http'), qr/four/, 'a kept http listener answers');
like(answer($d, 'udp'), qr/four/, 'a kept udp listener answers');

$t->write_file_expand('nginx.conf',
	conf($d, 'bad', http => "listen unix:$d/none/http.sock;"));
kill 'HUP', $t->read_file('nginx.pid');

for (1 .. 50) {
	last if $t->read_file('error.log') =~ /\[emerg\].*bind\(\)/;
	select undef, undef, undef, 0.1;
}

like($t->read_file('error.log'), qr/\[emerg\].*bind\(\)/, 'a reload fails');
like(answer($d, $_), qr/four/, "$_ answers after it") for @names;

sub reload {
	my ($t, $conf, $text) = @_;
	$t->write_file_expand('nginx.conf', $conf);
	kill 'HUP', $t->read_file('nginx.pid');
	for (1 .. 50) {
		last if http_get('/') =~ /$text$/;
		select undef, undef, undef, 0.1;
	}
	select undef, undef, undef, 0.5;
}

sub answer {
	my ($d, $name) = @_;
	my $udp = $name eq 'udp';
	unlink "$d/client.sock";
	my $s = IO::Socket::UNIX->new(
		Type => $udp ? SOCK_DGRAM : SOCK_STREAM,
		Peer => "$d/$name.sock",
		$udp ? (Local => "$d/client.sock") : ()
	)
		or return "connect: $!";
	$s->syswrite("GET / HTTP/1.0\r\n\r\n") if $name =~ /http|udp|kept/;
	my $r = '';
	while (IO::Select->new($s)->can_read(5)) {
		$s->sysread($r, 4096, length $r) or last;
		last if $r =~ /(one|two|three|four)$/;
	}
	return $r;
}

sub conf {
	my ($d, $text, %listen) = @_;
	my ($http, $stream, $udp) =
		map { $listen{$_} // '' } qw/http stream udp/;
	return <<"EOF";

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        listen       unix:$d/kept.sock;
        $http
        server_name  localhost;
        return 200 $text;
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen       127.0.0.1:8081;
        $stream
        $udp
        return $text;
    }
}

EOF
}
