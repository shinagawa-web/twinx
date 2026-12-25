#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/mail mail_ssl imap socket_ssl/)
	->has_daemon('openssl')->plan(7);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    server {
        listen     127.0.0.1:8993 ssl;
        protocol   imap;
        auth_http  http://127.0.0.1:8080/auth;

        auth_http_pass_client_cert on;

        ssl_certificate      localhost.crt;
        ssl_certificate_key  localhost.key;

        ssl_verify_client  optional_no_ca;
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

certificate($t, 'localhost', '/CN=localhost');
certificate($t, 'issuer', '/O=Some 100% Org/CN=The CA');
certificate($t, 'client', "/O=a\r\nX-Injected: b/CN=John Do\xc3\xa9", 'issuer');

my $auth = IO::Socket::INET->new(
	Proto => 'tcp',
	LocalAddr => '127.0.0.1:' . port(8080),
	Listen => 5,
	Reuse => 1
)
	or die "Can't create listening socket: $!\n";

$t->run();

my $r = request($t, $auth, 'client');

is(field($r, 'Subject'), 'CN=John Do\C3\A9,O=a\0D\0AX-Injected: b', 'subject');
is(field($r, 'Issuer'), 'CN=The CA,O=Some 100% Org', 'issuer');
unlike($r, qr/^X-Injected/m, 'no line break from a name');
like(field($r, 'Verify'), qr/^FAILED:[a-z ]+$/, 'verify');
like(field($r, 'Protocol'), qr/^TLSv1\.[23]$/, 'protocol');
like(field($r, 'Cipher'), qr/^[A-Z0-9_-]+$/, 'cipher');

my $pem = $t->read_file('client.crt');
$pem =~ s/ /%20/g;
$pem =~ s/\n/%0A/g;
is(field($r, 'Cert'), $pem, 'certificate');

sub certificate {
	my ($t, $name, $subject, $ca) = @_;
	my $d = $t->testdir();
	my @config = ('-config', "$d/openssl.conf");
	my @key = ('-keyout', "$d/$name.key");

	if (!$ca) {
		openssl($d, 'req', '-x509', '-new', '-utf8', '-subj', $subject,
			'-out', "$d/$name.crt", @key, @config);
		return;
	}

	openssl($d, 'req', '-new', '-utf8', '-subj', $subject,
		'-out', "$d/$name.csr", @key, @config);
	openssl($d, 'x509', '-req', '-in', "$d/$name.csr", '-CA', "$d/$ca.crt",
		'-CAkey', "$d/$ca.key", '-set_serial', 1, '-out', "$d/$name.crt");
}

sub openssl {
	my ($d, @args) = @_;
	my $pid = fork();
	die "Can't fork: $!\n" unless defined $pid;
	if (!$pid) {
		open STDOUT, '>>', "$d/openssl.out";
		open STDERR, '>&', \*STDOUT;
		exec 'openssl', @args;
	}
	waitpid($pid, 0);
	die "Can't run openssl @args\n" if $?;
}

sub request {
	my ($t, $auth, $name) = @_;
	my $d = $t->testdir();

	my $s = IO::Socket::SSL->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8993),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		SSL_cert_file => "$d/$name.crt",
		SSL_key_file => "$d/$name.key"
	)
		or die "Can't connect to nginx: $!\n";

	$s->syswrite('a01 LOGIN user secret' . CRLF);

	IO::Select->new($auth)->can_read(5) or return '';
	my $c = $auth->accept();

	my $request = '';
	while ($request !~ /\r\n\r\n/ && IO::Select->new($c)->can_read(5)) {
		$c->sysread($request, 4096, length $request) or last;
	}

	$c->syswrite(join CRLF, 'HTTP/1.0 200 OK', 'Auth-Status: denied', '', '');
	return $request;
}

sub field {
	my ($r, $name) = @_;
	return $r =~ /^Auth-SSL-$name: (.*?)\r$/m ? $1 : 'none';
}
