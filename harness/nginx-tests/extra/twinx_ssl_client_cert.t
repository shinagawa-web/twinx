#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy socket_ssl/)
	->has_daemon('openssl')->plan(2);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;

        ssl_verify_client optional_no_ca;

        location / {
            proxy_pass http://127.0.0.1:8081;
            proxy_set_header X-Cert [$ssl_client_cert];
            proxy_set_header X-Next next;
        }
    }
}

EOF

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

foreach my $name ('localhost', 'client') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->run_daemon(\&http_daemon, $t);
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

http_get(
	'/',
	PeerAddr => '127.0.0.1:' . port(8443),
	SSL => 1,
	SSL_cert_file => "$d/client.crt",
	SSL_key_file => "$d/client.key"
);

my $request = $t->read_file('request');
my $cert = $t->read_file('client.crt');
chomp $cert;
$cert =~ s/\n/\n\t/g;

my ($value) = $request =~ /^X-Cert: \[(.*?)\]/ms;
is($value, $cert, 'certificate');
like($request, qr/^X-Cert: \[[^\]]*\]\x0d\x0aX-Next: next\x0d\x0a/m,
	'next header');

sub http_daemon {
	my ($t) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => '127.0.0.1:' . port(8081),
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $request = '';
		while (sysread($client, $request, 4096, length($request))) {
			last if $request =~ /\x0d\x0a\x0d\x0a/;
		}

		$t->write_file('request', $request) if length($request);

		print $client "HTTP/1.1 200 OK\x0d\x0a"
			. "Connection: close\x0d\x0a\x0d\x0a";

		close $client;
	}
}
