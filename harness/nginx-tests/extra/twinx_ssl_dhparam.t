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

my $t = Test::Nginx->new()->has(qw/http http_ssl stream stream_ssl mail mail_ssl/)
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

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/cert.pem -keyout $d/cert.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";
system("openssl dhparam -dsaparam -out $d/dh2048.pem 2048 >>$d/openssl.out 2>&1") == 0
	or die "Can't create DH parameters: $!\n";
system("openssl dhparam -dsaparam -out $d/dh1024.pem 1024 >>$d/openssl.out 2>&1") == 0
	or die "Can't create DH parameters: $!\n";
$t->write_file('empty.pem', '');

my $dhe = 'DHE-RSA-AES128-GCM-SHA256';
my $refused = '"ssl_ciphers" allowing only DHE cipher suites is not implemented by twinx';

my @cases = (
	'missing file', 'ssl_dhparam nosuch.pem;',
	'emerg BIO_new_file("D/nosuch.pem") failed (SSL: error:80000002:system library::'
	. 'No such file or directory:calling fopen(D/nosuch.pem, r)'
	. ' error:10000080:BIO routines::no such file)',
	'a certificate', 'ssl_dhparam cert.pem;',
	'emerg PEM_read_bio_DHparams("D/cert.pem") failed (SSL: error:0480006C:PEM routines::no start line:Expecting: DH PARAMETERS)',
	'an empty file', 'ssl_dhparam empty.pem;',
	'emerg PEM_read_bio_DHparams("D/empty.pem") failed (SSL: error:0480006C:PEM routines::no start line:Expecting: DH PARAMETERS)',
	'1024 bits', 'ssl_dhparam dh1024.pem;',
	'emerg SSL_CTX_set_tmp_dh("D/dh1024.pem") failed (SSL: error:0A00018A:SSL routines::dh key too small)',
	'2048 bits', 'ssl_dhparam dh2048.pem;', 'ok',
	'DHE suites only, TLSv1.2', "ssl_dhparam dh2048.pem; ssl_ciphers $dhe; ssl_protocols TLSv1.2;",
	$twinx ? "emerg $refused" : 'ok',
	'DHE suites only, TLSv1.3 on', "ssl_dhparam dh2048.pem; ssl_ciphers $dhe; ssl_protocols TLSv1.2 TLSv1.3;",
	'ok',
);

my %blocks = (
	http => 'http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8443 ssl;'
		. ' ssl_certificate cert.pem; ssl_certificate_key cert.key; CONF } }',
	stream => 'stream { %%TEST_GLOBALS_STREAM%% server { listen 127.0.0.1:8443 ssl;'
		. ' ssl_certificate cert.pem; ssl_certificate_key cert.key; return 1; CONF } }',
	mail => 'mail { auth_http 127.0.0.1:8080/mail/auth; server {'
		. ' listen 127.0.0.1:8993 ssl; protocol imap;'
		. ' ssl_certificate cert.pem; ssl_certificate_key cert.key; CONF } }',
);

$t->plan(@cases / 3 * 3);

for my $module ('http', 'stream', 'mail') {
	for (my $i = 0; $i < @cases; $i += 3) {
		my ($name, $conf, $want) = @cases[$i .. $i + 2];
		(my $block = $blocks{$module}) =~ s/CONF/$conf/;
		is(said($t, $block), $want, "$module ssl_dhparam, $name");
	}
}

sub said {
	my ($t, $block) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', <<"EOF");
%%TEST_GLOBALS%%

events {
}

$block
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
	$err =~ s/\Q$d\E\/?/D\//g;
	return $err =~ /\[(emerg|warn)\] (?:\d+#\d+: )?(.*?)(?: in \S+:\d+)?$/m ? "$1 $2" : $err;
}
