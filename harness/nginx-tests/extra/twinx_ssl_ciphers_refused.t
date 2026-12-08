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

my $t = Test::Nginx->new()->has(qw/http http_ssl socket_ssl/)
	->has_daemon('openssl')->plan(16);

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;
my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/cert.pem -keyout $d/cert.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

my @lists = ('DHE-RSA-AES128-GCM-SHA256', 'DHE-RSA-AES128-GCM-SHA256:AES128-SHA',
	'AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA', 'AES128-SHA:CAMELLIA128-SHA');

for my $list (@lists) {
	my $refused = $list =~ /^DHE-[^:]*$/
		? '"ssl_ciphers" allowing only DHE cipher suites is not implemented by twinx'
		: "\"ssl_ciphers\" value \"$list\" is not implemented by twinx";
	is(said($t, $list, 'TLSv1.2'), $twinx ? "emerg $refused" : 'ok',
		"suites rustls lacks, TLSv1.2 only: $list");
	is(said($t, $list, 'TLSv1.2 TLSv1.3'), 'ok',
		"suites rustls lacks, TLSv1.3 on: $list");
}

for my $list ('NOSUCH-CIPHER', 'AES128-GCM-SHA257') {
	for my $protocols ('TLSv1.2', 'TLSv1.2 TLSv1.3') {
		like(said($t, $list, $protocols),
			qr/^emerg SSL_CTX_set_cipher_list\("\Q$list\E"\) failed/,
			"invalid name, $protocols: $list");
	}
}

my $servers = '';
for my $i (0 .. $#lists) {
	my $port = port(8443 + $i);
	$servers .= <<"EOF";
    server {
        listen       127.0.0.1:$port ssl;
        ssl_ciphers  $lists[$i];
        return 200 "protocol:\$ssl_protocol";
    }
EOF
}

$t->write_file_expand('nginx.conf', <<"EOF");
%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate      cert.pem;
    ssl_certificate_key  cert.key;
    ssl_protocols        TLSv1.2 TLSv1.3;

$servers}
EOF

$t->run();

for my $i (0 .. $#lists) {
	like(get13(8443 + $i), qr/protocol:TLSv1\.3$/,
		"TLSv1.3 client served: $lists[$i]");
}

sub get13 {
	my ($port) = @_;
	my $s = IO::Socket::SSL->new(
		PeerAddr => '127.0.0.1:' . port($port),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		SSL_version => 'TLSv1_3',
	) or return "connect failed: $IO::Socket::SSL::SSL_ERROR";
	return http_get('/', socket => $s);
}

sub said {
	my ($t, $list, $protocols) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', <<"EOF");
%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8443 ssl;
        ssl_certificate      cert.pem;
        ssl_certificate_key  cert.key;
        ssl_ciphers          $list;
        ssl_protocols        $protocols;
    }
}
EOF

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf', '-e', 'test.log', '-t')
			or POSIX::_exit(1);
	}

	for (1 .. 500) {
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";

	my $err = $t->read_file('test.err');
	return 'ok' if $err =~ /test is successful/;
	return $err =~ /\[(emerg|warn)\] (?:\d+#\d+: )?(.*?)(?: in \S+:\d+)?$/m ? "$1 $2" : $err;
}
