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
use IO::Socket::INET;

my $t = Test::Nginx->new()->has(qw/http http_ssl stream stream_ssl/)
	->has_daemon('openssl');

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;
my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

$t->write_file('ext.conf', <<EOF);
[ ocsp ]
basicConstraints = CA:FALSE
authorityInfoAccess = OCSP;URI:http://127.0.0.1:8081/ocsp
[ plain ]
basicConstraints = CA:FALSE
EOF

sub openssl {
	my ($args) = @_;
	system("openssl $args >>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate: $!\n";
}

openssl("req -x509 -new -config $d/openssl.conf -subj /CN=root/ "
	. "-out $d/root.crt -keyout $d/root.key");

my $serial = 1;
for my $name ('ocsp', 'plain') {
	openssl("req -new -config $d/openssl.conf -subj /CN=localhost/ "
		. "-out $d/$name.csr -keyout $d/$name.key");
	openssl("x509 -req -in $d/$name.csr -CA $d/root.crt -CAkey $d/root.key "
		. "-set_serial " . $serial++ . " -days 30 "
		. "-extfile $d/ext.conf -extensions $name -out $d/$name.crt");
	$t->write_file("$name-chain.crt",
		$t->read_file("$name.crt") . $t->read_file('root.crt'));
}

openssl("req -x509 -new -config $d/openssl.conf -subj /CN=ec/ "
	. "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 "
	. "-out $d/ec.crt -keyout $d/ec.key");

my $ignored = '"ssl_stapling" ignored, ';
my $ocsp = 'ssl_certificate ocsp-chain.crt; ssl_certificate_key ocsp.key;';

my @cases = (
	'certificate with an OCSP URL and its issuer', 'http',
	"$ocsp ssl_stapling on;", [],
	'issuer in ssl_trusted_certificate', 'http',
	'ssl_certificate ocsp.crt; ssl_certificate_key ocsp.key;'
	. ' ssl_trusted_certificate root.crt; ssl_stapling on;', [],
	'stapling off', 'http',
	'ssl_certificate plain.crt; ssl_certificate_key plain.key;', [],
	'no OCSP URL', 'http',
	'ssl_certificate plain-chain.crt; ssl_certificate_key plain.key;'
	. ' ssl_stapling on;',
	[$ignored . 'no OCSP responder URL in the certificate "D/plain-chain.crt"'],
	'no issuer', 'http',
	'ssl_certificate ocsp.crt; ssl_certificate_key ocsp.key; ssl_stapling on;',
	[$ignored . 'issuer certificate not found for certificate "D/ocsp.crt"'],
	'no issuer before the responder', 'http',
	'ssl_certificate plain.crt; ssl_certificate_key plain.key;'
	. ' ssl_stapling on; ssl_stapling_responder https://127.0.0.1:1/;',
	[$ignored . 'issuer certificate not found for certificate "D/plain.crt"'],
	'responder with an invalid prefix', 'http',
	"$ocsp ssl_stapling on; ssl_stapling_responder https://127.0.0.1:1/;",
	[$ignored . 'invalid URL prefix in OCSP responder'
		. ' "https://127.0.0.1:1/" in the certificate "D/ocsp-chain.crt"'],
	'responder host not found', 'http',
	"$ocsp ssl_stapling on;"
	. ' ssl_stapling_responder http://nonexistent.invalid:8081/ocsp;',
	[$ignored . 'host not found in OCSP responder'
		. ' "nonexistent.invalid:8081/ocsp" in the certificate'
		. ' "D/ocsp-chain.crt"'],
	'responder with an invalid port', 'http',
	"$ocsp ssl_stapling on; ssl_stapling_responder http://127.0.0.1:0/;",
	[$ignored . 'invalid port in OCSP responder "127.0.0.1:0/"'
		. ' in the certificate "D/ocsp-chain.crt"'],
	'two certificates', 'http',
	'ssl_certificate plain.crt; ssl_certificate_key plain.key;'
	. ' ssl_certificate ec.crt; ssl_certificate_key ec.key;'
	. ' ssl_stapling on;',
	[$ignored . 'issuer certificate not found for certificate "D/plain.crt"',
	$ignored . 'issuer certificate not found for certificate "D/ec.crt"'],
	'stream, no OCSP URL', 'stream',
	'ssl_certificate plain-chain.crt; ssl_certificate_key plain.key;'
	. ' ssl_stapling on;',
	[$ignored . 'no OCSP responder URL in the certificate "D/plain-chain.crt"'],
	'stream, responder host not found', 'stream',
	"$ocsp ssl_stapling on;"
	. ' ssl_stapling_responder http://nonexistent.invalid/;',
	[$ignored . 'host not found in OCSP responder "nonexistent.invalid/"'
		. ' in the certificate "D/ocsp-chain.crt"'],
);

my %blocks = (
	http => 'http { %%TEST_GLOBALS_HTTP%% server {'
		. ' listen 127.0.0.1:8443 ssl; server_name localhost; CONF } }',
	stream => 'stream { %%TEST_GLOBALS_STREAM%% server {'
		. ' listen 127.0.0.1:8443 ssl; return 1; CONF } }',
);

my @ways = $twinx ? ('-t', 'check', 'check --offline') : ('-t');

$t->plan(@cases / 4 * @ways * 2 + @ways * 2 + 2);

for (my $i = 0; $i < @cases; $i += 4) {
	my ($name, $module, $conf, $want) = @cases[$i .. $i + 3];
	(my $block = $blocks{$module}) =~ s/CONF/$conf/;
	for my $way (@ways) {
		my ($status, @warned) = said($t, $block, $way);
		is($status, 0, "$way, $name, accepted");
		my @expected = $way eq 'check --offline' ? () : @$want;
		is(join("\n", @warned), join("\n", @expected), "$way, $name, warnings");
	}
}

my $commanded = 'ssl_certificate ocsp.crt; ssl_certificate_key ocsp.key;'
	. ' ssl_stapling on; ssl_conf_command Certificate nosuch.pem;'
	. ' ssl_conf_command PrivateKey ocsp.key;';
(my $refused = $blocks{http}) =~ s/CONF/$commanded/;
for my $way (@ways) {
	my ($status, @warned) = said($t, $refused, $way);
	my $offline = $way eq 'check --offline';
	is($status ? 'refused' : 'accepted', $offline ? 'accepted' : 'refused',
		"$way, ssl_conf_command after stapling");
	is(join("\n", @warned), $offline ? '' : $ignored
		. 'issuer certificate not found for certificate "D/ocsp.crt"',
		"$way, ssl_conf_command after stapling, warning kept");
}

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8443 ssl;
        server_name localhost;

        ssl_certificate ocsp-chain.crt;
        ssl_certificate_key ocsp.key;
        ssl_stapling on;
        ssl_stapling_responder HTTP://127.0.0.1:8081/ocsp;
    }
}

EOF

$t->run_daemon(\&responder, port(8081), $d);
$t->waitforsocket('127.0.0.1:' . port(8081));
$t->run();

system('openssl s_client -connect 127.0.0.1:' . port(8443)
	. " -servername localhost -status </dev/null >>$d/s_client.out 2>&1");

my $asked = '';
for (1 .. 50) {
	$asked = -e "$d/ocsp.req" ? $t->read_file('ocsp.req') : '';
	last if $asked;
	select undef, undef, undef, 0.1;
}

like($asked, qr{^GET /ocsp/\S+ HTTP/1\.0\x0d?$}m,
	'responder with an uppercase scheme is asked');
like($asked, qr{^Host: 127\.0\.0\.1}mi, 'responder asked with its host');

sub responder {
	my ($port, $d) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);
		my $request = '';
		while (my $line = <$client>) {
			$request .= $line;
			last if $line =~ /^\x0d?\x0a?$/;
		}
		if (open my $fh, '>>', "$d/ocsp.req") {
			print $fh $request;
			close $fh;
		}
		print $client "HTTP/1.0 404 Not Found\x0d\x0a"
			. "Connection: close\x0d\x0a\x0d\x0a";
		close $client;
	}
}

sub said {
	my ($t, $block, $way) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', <<"EOF");
%%TEST_GLOBALS%%

events {
}

$block
EOF

	my @run = $way eq '-t'
		? ('-p', "$d/", '-c', 'test.conf', '-e', 'test.log', '-t')
		: ((split / /, $way), "$d/test.conf");

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', "$d/test.out";
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, @run) or POSIX::_exit(1);
	}

	my $status;
	for (1 .. 1000) {
		if (waitpid($pid, WNOHANG) != 0) {
			$status = $? >> 8;
			last;
		}
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";

	my $out = $t->read_file('test.out') . $t->read_file('test.err');
	$out =~ s/\Q$d\E\/?/D\//g;
	my @warned = $out =~ /(?:\[warn\] (?:\d+#\d+: )?|^warning: )(.*)$/mg;
	return ($status, @warned);
}
