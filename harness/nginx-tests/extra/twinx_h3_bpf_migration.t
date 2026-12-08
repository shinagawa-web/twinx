#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'must be root') if $> != 0;

my $t = Test::Nginx->new()->has(qw/http proxy http_v3 cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

worker_processes 2;

events {
}

quic_bpf on;

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic reuseport;
        server_name  localhost;

        location / {
            return 200 $pid;
        }

        location /body {
            proxy_pass http://127.0.0.1:8081;
            proxy_set_header X-Pid $pid;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 $http_x_pid;
        }
    }
}

EOF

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

$t->try_run('no quic_bpf')->plan(5);

my $s = Test::Nginx::HTTP3->new();
$s->new_connection_id(1, 0, "connection_id_1", "reset_token_0001");
my $frames = $s->read(all => [{ type => 'NCID' }]);
my ($frame) = grep { $_->{type} eq 'NCID' } @$frames;
($frame) = @{$s->{ncid}} unless $frame;

my $pid = data($s, $s->new_stream());
like($pid, qr/^\d+$/, 'request before reload');

my $sid = $s->new_stream({ body_more => 1, headers => [
	{ name => ':method', value => 'GET' },
	{ name => ':scheme', value => 'https' },
	{ name => ':path', value => '/body' },
	{ name => ':authority', value => 'localhost' }]});

reload($t, 2);

my $old = $s->{socket};
$s->{socket} = IO::Socket::INET->new(
	Proto => 'udp',
	LocalAddr => '127.0.0.1',
	PeerAddr => '127.0.0.1:' . port(8980),
);
isnt($s->{socket}->sockport(), $old->sockport(), 'source port changed');

$s->{scid} = "connection_id_1";
$s->{dcid} = $frame->{cid};
$s->ping();

$frames = $s->read(all => [{ type => 'PATH_CHALLENGE' }]);
($frame) = grep { $_->{type} eq 'PATH_CHALLENGE' } @$frames;
$s->path_response($frame->{data}) if $frame;

$s->h3_body('', $sid, {});
is(data($s, $sid), $pid, 'same worker after reload and port change');

for (1 .. 100) {
	my @e = $t->read_file('error.log') =~ /worker process \d+ exited with code/g;
	last if @e >= 2;
	select undef, undef, undef, 0.1;
}

my $n = Test::Nginx::HTTP3->new();
my $new = $n && data($n, $n->new_stream());
like($new, qr/^\d+$/, 'new connection after reload');
isnt($new, $pid, 'new connection, new worker');

sub data {
	my ($s, $sid) = @_;

	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq 'DATA' } @$frames;

	return $frame ? $frame->{data} : undef;
}

sub reload {
	my ($t, $workers) = @_;

	my @m = $t->read_file('error.log') =~ /gracefully shutting down/g;

	$t->reload();

	for (1 .. 50) {
		my @n = $t->read_file('error.log') =~ /gracefully shutting down/g;
		last if @n >= @m + $workers;
		select undef, undef, undef, 0.1;
	}
}
