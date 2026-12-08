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
	->has_daemon('openssl')->plan(14);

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

my $low = 'DEFAULT:@SECLEVEL=0';

is(said($t, 'TLSv1 TLSv1.1', 'HIGH:!aNULL:!MD5'), 'ok', 'legacy only, default ciphers');
is(said($t, 'SSLv2 SSLv3', 'HIGH:!aNULL:!MD5'), 'ok', 'SSLv2 SSLv3 only, default ciphers');
is(said($t, 'TLSv1 TLSv1.1', $low), $twinx
	? "emerg \"ssl_ciphers\" value \"$low\" is not implemented by twinx" : 'ok',
	'legacy only, security level 0');

$t->write_file_expand('nginx.conf', <<"EOF");
%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    error_log  %%TESTDIR%%/info.log info;

    ssl_certificate      cert.pem;
    ssl_certificate_key  cert.key;

    server {
        listen       127.0.0.1:8443 ssl;
        ssl_protocols  TLSv1 TLSv1.1;
        return 200 "protocol:\$ssl_protocol";
    }

    server {
        listen       127.0.0.1:8444 ssl;
        ssl_protocols  SSLv2 SSLv3 TLSv1 TLSv1.1 TLSv1.2;
        return 200 "protocol:\$ssl_protocol";
    }
}
EOF

$t->run();

for my $port (8443, 8444) {
	for my $version ('TLSv1', 'TLSv1_1') {
		is(get($port, $version), "connect failed", "port $port, $version client");
	}
}
like(get(8444, 'TLSv1_2'), qr/protocol:TLSv1\.2$/, 'TLSv1.2 client served');
is(get(8443, 'TLSv1_2'), "connect failed", 'TLSv1.2 client, legacy only');

$t->stop();

my @lines = grep { /SSL|handshak/ } split /\n/, $t->read_file('info.log');
diag("log: $_") for @lines;
ok(1, 'log read');

SKIP: {
	skip 'refused by twinx', 3 if $twinx;
	$t->write_file_expand('nginx.conf', <<"EOF");
%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate      cert.pem;
    ssl_certificate_key  cert.key;

    server {
        listen       127.0.0.1:8445 ssl;
        ssl_protocols  SSLv3 TLSv1 TLSv1.1;
        ssl_ciphers    $low;
        return 200 "protocol:\$ssl_protocol";
    }
}
EOF
	$t->run();
	my $r10 = get(8445, 'TLSv1');
	my $r11 = get(8445, 'TLSv1_1');
	diag("seclevel 0: TLSv1 [$r10] TLSv1.1 [$r11]");
	like($r10, qr/protocol:TLSv1$/, 'security level 0, TLSv1 client served');
	like($r11, qr/protocol:TLSv1\.1$/, 'security level 0, TLSv1.1 client served');
	ok(1, 'done');
	$t->stop();
}

sub get {
	my ($port, $version) = @_;
	my $s = IO::Socket::SSL->new(
		PeerAddr => '127.0.0.1:' . port($port),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		SSL_version => $version,
		SSL_cipher_list => 'DEFAULT:@SECLEVEL=0',
	);
	unless ($s) {
		diag("port $port $version: $IO::Socket::SSL::SSL_ERROR");
		return "connect failed";
	}
	return http_get('/', socket => $s);
}

sub said {
	my ($t, $protocols, $list) = @_;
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
	diag("-t $protocols / $list: $err");
	return 'ok' if $err =~ /test is successful/;
	return $err =~ /\[(emerg|warn)\] (?:\d+#\d+: )?(.*?)(?: in \S+:\d+)?$/m ? "$1 $2" : $err;
}
