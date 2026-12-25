#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Socket qw/ MSG_PEEK /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v3 rewrite proxy cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        quic_retry on;
        quic_host_key host.key;
        client_header_timeout 3s;
        keepalive_timeout 5s;

        location / {
            return 200 ok;
        }

        location /hang {
            proxy_pass http://127.0.0.1:8081;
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

$t->write_file('host.key', 'x' x 32);
$t->run_daemon(\&hang, port(8081));
$t->plan(3)->run()->waitforsocket('127.0.0.1:' . port(8081));

my $hold = hold(8980);
my @clients = map { retried(8980) } 1 .. 4;

kill 'HUP', $t->read_file('nginx.pid');
select undef, undef, undef, 0.5;

$_->retry(probe => 1) for @clients;
my @got = map { answer($_) } @clients;

for (1 .. 20) {
	my @left = grep { $got[$_] =~ /nothing|retry/ } 0 .. $#clients;
	last unless @left;
	$clients[$_]->initial() for @left;
	$got[$_] = answer($clients[$_]) for @left;
}

is(scalar(grep { $_ eq 'closed' } @got), 0, 'reload - not refused');
is("@got", 'served served served served', 'reload - repeated Initial served');

undef $hold;
undef @clients;
$t->stop();
$t->run();

$hold = hold(8980);
my $s = retried(8980);

kill 'QUIT', $t->read_file('nginx.pid');
select undef, undef, undef, 0.5;

$s->retry(probe => 1);
select undef, undef, undef, 0.5;
isnt(answer($s), 'closed', 'quit - not refused');

undef $hold;

sub hold {
	my ($port) = @_;
	my $s = Test::Nginx::HTTP3->new($port);
	$s->new_stream({ path => '/hang' });
	$s->read(wait => 0.5, all => [{ type => 'NEVER' }]);
	return $s;
}

sub retried {
	my ($port) = @_;
	my $s = Test::Nginx::HTTP3->new($port, probe => 1);
	IO::Select->new($s->{socket})->can_read(5) or die "no Retry\n";
	$s->{socket}->sysread(my $buf, 65527);
	(undef, undef, $s->{token}) = $s->decrypt_retry($buf);
	return $s;
}

sub answer {
	my ($s) = @_;
	return 'nothing' unless IO::Select->new($s->{socket})->can_read(0.1);
	$s->{socket}->recv(my $buf, 65527, MSG_PEEK);
	if ((ord($buf) & 0xf0) == 0xf0) {
		$s->{socket}->sysread($buf, 65527);
		return 'retry';
	}
	my (undef, $plain) = (bless { %$s }, ref $s)->decrypt_aead($buf);
	return 'closed' if grep { $_->{type} eq 'CONNECTION_CLOSE' }
		@{Test::Nginx::HTTP3::parse_frames($plain)};
	$s->handshake();
	return $s->{keys}[3] ? 'served' : 'unfinished';
}

sub hang {
	my ($port) = @_;
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	my @held;
	while (my $client = $server->accept()) {
		push @held, $client;
	}
}
