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
$t->write_file('locked.key', $t->read_file('cert.key'));
chmod 0000, "$d/locked.key";

my $missing = 'BIO_new_file() failed (SSL: error:80000002:system library::'
	. 'No such file or directory:calling fopen(D/FILE, r)'
	. ' error:10000080:BIO routines::no such file)';
my $denied = 'BIO_new_file() failed (SSL: error:8000000D:system library::'
	. 'Permission denied:calling fopen(D/FILE, r)'
	. ' error:10080002:BIO routines::system lib)';

sub failed {
	my ($text, $file) = @_;
	(my $said = $text) =~ s/FILE/$file/;
	return $said;
}

my $all = [qw/ http stream mail /];
my $tls = [qw/ http stream /];

my @cases = (
	'loaded', $all, 'ssl_certificate cert.pem; ssl_certificate_key cert.key;', 'ok',
	'missing certificate', $all, 'ssl_certificate nosuch.pem; ssl_certificate_key cert.key;',
	'emerg cannot load certificate "D/nosuch.pem": ' . failed($missing, 'nosuch.pem'),
	'missing key', $all, 'ssl_certificate cert.pem; ssl_certificate_key nosuch.key;',
	'emerg cannot load certificate key "D/nosuch.key": ' . failed($missing, 'nosuch.key'),
	'missing client CA', $all, 'ssl_certificate cert.pem; ssl_certificate_key cert.key;'
	. ' ssl_verify_client on; ssl_client_certificate nosuch.crt;',
	'emerg cannot load certificate "D/nosuch.crt": ' . failed($missing, 'nosuch.crt'),
	'missing CRL', $all, 'ssl_certificate cert.pem; ssl_certificate_key cert.key;'
	. ' ssl_verify_client on; ssl_client_certificate cert.pem; ssl_crl nosuch.crl;',
	'emerg cannot load CRL "D/nosuch.crl": ' . failed($missing, 'nosuch.crl'),
	'missing stapling file', $tls, 'ssl_certificate cert.pem; ssl_certificate_key cert.key;'
	. ' ssl_stapling on; ssl_stapling_file nosuch.der;',
	'emerg BIO_new_file("D/nosuch.der") failed (SSL: error:80000002:system library::'
	. 'No such file or directory:calling fopen(D/nosuch.der, rb)'
	. ' error:10000080:BIO routines::no such file)',
	'missing ssl_conf_command certificate', $all, 'ssl_certificate cert.pem; ssl_certificate_key cert.key;'
	. ' ssl_conf_command Certificate nosuch.pem;',
	qr{^emerg \QSSL_CONF_cmd("Certificate", "D/nosuch.pem") failed (SSL: error:80000002:system library::No such file or directory:calling fopen(D/nosuch.pem, r)\E},
	'rejecting with a missing ticket key', $tls, 'ssl_reject_handshake on; ssl_session_ticket_key nosuch.key;',
	'emerg open() "D/nosuch.key" failed (2: No such file or directory)',
);

push @cases,
	'unreadable key', $all, 'ssl_certificate cert.pem; ssl_certificate_key locked.key;',
	'emerg cannot load certificate key "D/locked.key": ' . failed($denied, 'locked.key')
	if $> != 0;

my %blocks = (
	http => 'http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8443 ssl; CONF } }',
	stream => 'stream { %%TEST_GLOBALS_STREAM%% server { listen 127.0.0.1:8443 ssl; return 1; CONF } }',
	mail => 'mail { auth_http 127.0.0.1:8080/mail/auth; server {'
		. ' listen 127.0.0.1:8993 ssl; protocol imap; CONF } }',
);

my $plain_mail = 'mail { auth_http 127.0.0.1:8080/mail/auth;'
	. ' ssl_certificate nosuch.pem; ssl_certificate_key nosuch.key;'
	. ' server { listen 127.0.0.1:8143; protocol imap; } }';

my @ways = $twinx ? ('-t', 'check', 'check --offline') : ('-t');

my $runs = 0;
for (my $i = 0; $i < @cases; $i += 4) {
	$runs += @{$cases[$i + 1]};
}

$t->plan(($runs + 1) * @ways);

for my $module ('http', 'stream', 'mail') {
	for (my $i = 0; $i < @cases; $i += 4) {
		my ($name, $modules, $conf, $want) = @cases[$i .. $i + 3];
		next unless grep { $_ eq $module } @$modules;
		(my $block = $blocks{$module}) =~ s/CONF/$conf/;
		for my $way (@ways) {
			my $got = said($t, $block, $way);
			if ($way eq 'check --offline') {
				is($got, 'ok', "$module $way, $name");
			} elsif (ref $want) {
				like($got, $want, "$module $way, $name");
			} else {
				is($got, $want, "$module $way, $name");
			}
		}
	}
}

for my $way (@ways) {
	is(said($t, $plain_mail, $way), 'ok', "mail $way, certificates without TLS are not loaded");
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
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, @run) or POSIX::_exit(1);
	}

	my $status;
	for (1 .. 500) {
		if (waitpid($pid, WNOHANG) != 0) {
			$status = $?;
			last;
		}
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";

	my $err = $t->read_file('test.err');
	return 'ok' if $err =~ /test is successful/;
	return 'ok' if $way ne '-t' && defined $status && $status == 0;
	$err =~ s/\Q$d\E\/?/D\//g;
	return "emerg $1" if $way ne '-t' && $err =~ /^twinx: (.*?)(?: in \S+:\d+)?$/m;
	return $err =~ /\[(emerg|warn)\] (?:\d+#\d+: )?(.*?)(?: in \S+:\d+)?$/m ? "$1 $2" : $err;
}
