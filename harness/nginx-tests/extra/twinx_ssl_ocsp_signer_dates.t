#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use POSIX qw/ strftime /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_end /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl socket_ssl/)
	->has_daemon('openssl');

plan(skip_all => 'no OCSP support in BoringSSL')
	if $t->has_module('BoringSSL');

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key server.key;
    ssl_certificate server.crt;

    ssl_verify_client on;
    ssl_client_certificate root.crt;
    ssl_ocsp leaf;

    add_header X-Verify $ssl_client_verify always;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_ocsp_responder http://127.0.0.1:8081/valid;
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  localhost;

        ssl_ocsp_responder http://127.0.0.1:8081/ended;
    }

    server {
        listen       127.0.0.1:8445 ssl;
        server_name  localhost;

        ssl_ocsp_responder http://127.0.0.1:8081/future;
    }

    server {
        listen       127.0.0.1:8446 ssl;
        server_name  localhost;

        ssl_ocsp_responder http://127.0.0.1:8081/answer_ended;
    }

    server {
        listen       127.0.0.1:8447 ssl;
        server_name  localhost;

        ssl_ocsp_responder http://127.0.0.1:8081/answer_future;
    }

    server {
        listen       127.0.0.1:8448 ssl;
        server_name  localhost;

        ssl_ocsp_responder http://127.0.0.1:8081/answer_just_ended;
    }

    server {
        listen       127.0.0.1:8449 ssl;
        server_name  localhost;

        ssl_ocsp_responder http://127.0.0.1:8081/answer_near_future;
    }

    server {
        listen       127.0.0.1:8450 ssl;
        server_name  localhost;

        ssl_ocsp_responder http://127.0.0.1:8081/answer;
    }

    server {
        listen       127.0.0.1:8451 ssl;
        server_name  localhost;

        ssl_ocsp_responder http://127.0.0.1:8081/damaged;
    }

    server {
        listen       127.0.0.1:8452 ssl;
        server_name  localhost;

        ssl_ocsp_responder http://127.0.0.1:8081/answer_cached;
        ssl_ocsp_cache shared:OCSP:1m;
    }
}

END

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
x509_extensions = myca_extensions
[ req_distinguished_name ]
[ myca_extensions ]
basicConstraints = critical,CA:TRUE
EOF

$t->write_file('ca.conf', <<EOF);
[ ca ]
default_ca = myca

[ myca ]
new_certs_dir = $d
database = $d/certindex
default_md = sha256
policy = myca_policy
serial = $d/certserial
default_days = 1

[ myca_policy ]
commonName = supplied

[ signer ]
extendedKeyUsage = OCSPSigning
EOF

foreach my $name ('root', 'server') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->write_file('certserial', '1000');
$t->write_file('certindex', '');
$t->write_file('index.html', '');

issue($d, 'end', '');

system("openssl ocsp -issuer $d/root.crt -cert $d/end.crt "
	. "-reqout $d/req.der >>$d/openssl.out 2>&1") == 0
	or die "Can't create OCSP request: $!\n";

my %dates = (
	valid => '-startdate 20200101000000Z -enddate 20490101000000Z',
	ended => '-startdate 20200101000000Z -enddate 20210101000000Z',
	future => '-startdate 20480101000000Z -enddate 20490101000000Z',
);

foreach my $name (sort keys %dates) {
	issue($d, $name, "-extensions signer $dates{$name}");

	system("openssl ocsp -index $d/certindex -CA $d/root.crt "
		. "-rsigner $d/$name.crt -rkey $d/$name.key "
		. "-reqin $d/req.der -respout $d/$name.der -ndays 1 "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create OCSP response for $name: $!\n";
}

system("openssl ocsp -index $d/certindex -CA $d/root.crt "
	. "-rsigner $d/root.crt -rkey $d/root.key -resp_no_certs "
	. "-reqin $d/req.der -respout $d/answer.der -ndays 1 "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create OCSP response: $!\n";

my $now = time();

answer($t, 'answer_ended', $now - 3600, $now - 600);
answer($t, 'answer_future', $now + 600, $now + 3600);
answer($t, 'answer_just_ended', $now - 3600, $now - 200);
answer($t, 'answer_near_future', $now + 200, $now + 3600);

my $damaged = $t->read_file('answer.der');
substr($damaged, -1) ^= "\x01";
$t->write_file('damaged.der', $damaged);

$t->run_daemon(\&http_daemon, $d, port(8081));
$t->run()->plan(11);

$t->waitforsocket("127.0.0.1:" . port(8081));

my $failed = '400 FAILED:certificate status request failed';

is(get($d, 8443), '200 SUCCESS', 'valid responder certificate');
is(get($d, 8444), $failed, 'responder certificate has expired');
is(get($d, 8445), $failed, 'responder certificate is not yet valid');

is(get($d, 8446), $failed, 'answer has expired');
is(get($d, 8447), $failed, 'answer is not yet valid');
is(get($d, 8448), '200 SUCCESS', 'answer expired less than 5 minutes ago');
is(get($d, 8449), '200 SUCCESS', 'answer valid in less than 5 minutes');

is(get($d, 8450), '200 SUCCESS', 'answer signed by the CA');
is(get($d, 8451), $failed, 'answer with a damaged signature');

my ($end, $before, $again);

for (1 .. 5) {
	$end = time() + 2;
	answer($t, 'answer_cached', $now - 3600, $end);
	get($d, 8452);
	$before = asked($d, 'answer_cached');
	$again = get($d, 8452) . ' ' . (asked($d, 'answer_cached') - $before);
	last if time() < $end;
	select undef, undef, undef, 0.05 while time() < $end;
}

is($again, '200 SUCCESS 0', 'cached answer used until it expires');

select undef, undef, undef, 0.05 while time() < $end;

$before = asked($d, 'answer_cached');
$again = get($d, 8452) . ' ' . (asked($d, 'answer_cached') - $before);
is($again, '200 SUCCESS 1', 'cached answer expired, responder asked again');

sub answer {
	my ($t, $name, @dates) = @_;
	my $d = $t->testdir();
	my $der = $t->read_file('answer.der');

	my @times = map { strftime('%Y%m%d%H%M%SZ', gmtime($_)) } @dates;
	$der =~ s/(\x18\x0f\d{14}Z.*?\x18\x0f)\d{14}Z(.*?\x18\x0f)\d{14}Z/$1$times[0]$2$times[1]/s
		or die "Can't find dates in OCSP response\n";

	$der =~ /\x30\x01\x01\x04\x82..\x30\x82..(?=\x30)/s
		or die "Can't find data in OCSP response\n";
	my $data = substr($der, $+[0]);
	my ($n) = unpack('x C', $data);
	my $size = $n < 128 ? 2 + $n
		: $n == 129 ? 3 + unpack('x2 C', $data)
		: 4 + unpack('x2 n', $data);

	$t->write_file("$name.data", substr($data, 0, $size));
	system("openssl dgst -sha256 -sign $d/root.key "
		. "-out $d/$name.sig $d/$name.data "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't sign OCSP response for $name: $!\n";

	substr($der, -256) = $t->read_file("$name.sig");
	$t->write_file("$name.der", $der);
}

sub issue {
	my ($d, $name, $options) = @_;

	system("openssl req -new "
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.csr -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create request for $name: $!\n";

	system("openssl ca -batch -config $d/ca.conf $options "
		. "-keyfile $d/root.key -cert $d/root.crt "
		. "-subj /CN=$name/ -in $d/$name.csr -out $d/$name.crt "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't sign certificate for $name: $!\n";
}

sub get {
	my ($d, $port) = @_;
	my $s = http(
		"GET / HTTP/1.0\nHost: localhost\n\n",
		start => 1, PeerAddr => '127.0.0.1:' . port($port),
		SSL => 1,
		SSL_cert_file => "$d/end.crt",
		SSL_key_file => "$d/end.key"
	) || return;
	my $r = http_end($s) // '';
	my ($status) = $r =~ m!^HTTP/1.1 (\d+)!;
	my ($verify) = $r =~ /^X-Verify: (.*?)\r$/m;
	return join ' ', $status // '', $verify // '';
}

sub asked {
	my ($d, $name) = @_;
	return -s "$d/asked.$name" || 0;
}

sub http_daemon {
	my ($d, $port) = @_;
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $headers = '';

		while (<$client>) {
			Test::Nginx::log_core('||', $_);
			$headers .= $_;
			last if (/^\x0d?\x0a?$/);
		}

		next unless $headers =~ /^GET\s+\/(\w+)\/[^ ]+\s+HTTP/i;

		my $name = $1;

		open my $asked, '>>', "$d/asked.$name" or die "Can't open: $!";
		print $asked '.';
		close $asked;

		local $/;
		open my $fh, '<', "$d/$name.der" or die "Can't open $name.der: $!";
		binmode $fh;
		my $content = <$fh>;
		close $fh;

		print $client <<"EOF" . $content;
HTTP/1.1 200 OK
Connection: close
Content-Type: application/ocsp-response

EOF
	}
}
