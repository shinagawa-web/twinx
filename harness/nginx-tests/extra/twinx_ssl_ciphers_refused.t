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

my $t = Test::Nginx->new()->has(qw/http http_ssl/)->has_daemon('openssl')
	->plan(4);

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

for my $list ('AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA', 'AES128-SHA:CAMELLIA128-SHA') {
	is(said($t, $list),
		$twinx ? "emerg \"ssl_ciphers\" value \"$list\" is not implemented by twinx"
			: 'ok',
		"suites rustls lacks: $list");
}

for my $list ('NOSUCH-CIPHER', 'AES128-GCM-SHA257') {
	like(said($t, $list), qr/^emerg SSL_CTX_set_cipher_list\("\Q$list\E"\) failed/,
		"invalid name: $list");
}

sub said {
	my ($t, $list) = @_;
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
