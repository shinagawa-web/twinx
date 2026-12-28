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

my %old = map { $_ => 1 } reload($t, 2);

my @new = connect_any(32, 4);
is(grep({ /^\d+$/ } @new), 4, 'new connections while old worker drains');
is(grep({ $old{$_} } @new), 0, 'new connections, new workers');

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

sub data {
	my ($s, $sid) = @_;

	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq 'DATA' } @$frames;

	return $frame ? $frame->{data} : undef;
}

sub connect_any {
	my ($tries, $wanted) = @_;

	my (%c, @pids);
	my $select = IO::Select->new();

	for my $try (1 .. $tries) {
		my $n = Test::Nginx::HTTP3->new(undef, probe => 1);
		$c{fileno($n->{socket})} = $n;
		$select->add($n->{socket});

		my ($ready) = $select->can_read($try < $tries ? 0.1 : 3);
		next unless $ready;

		$select->remove($ready);
		$n = $c{fileno($ready)};
		push @pids, eval { $n->retry() && data($n, $n->new_stream()) } // '';
		last if @pids == $wanted or $pids[-1] eq '';
	}
	return @pids;
}

sub reload {
	my ($t, $workers) = @_;

	my %m = map { $_ => 1 } draining($t);

	$t->reload();

	my @n;
	for (1 .. 500) {
		@n = grep { !$m{$_} } draining($t);
		last if @n >= $workers;
		select undef, undef, undef, 0.01;
	}
	return @n;
}

sub draining {
	my ($t) = @_;

	return $t->read_file('error.log')
		=~ /(\d+)#\d+: gracefully shutting down/g;
}
