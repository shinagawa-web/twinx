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

my $t = Test::Nginx->new()->has(qw/mail mail_ssl/);

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

my $skipped = 'ssl_dhparam nosuch.pem; ssl_ciphers NOPE; ssl_ecdh_curve nosuch;'
	. ' ssl_verify_client on; ssl_client_certificate nosuch.crt;'
	. ' ssl_trusted_certificate nosuch.crt; ssl_crl nosuch.crl;'
	. ' ssl_session_ticket_key nosuch.key; ssl_session_cache shared:MAILTLS:1m;'
	. ' ssl_conf_command Protocol TLSv1.4;';

my $auth = 'auth_http 127.0.0.1:8080/mail/auth;';
my $no_key = qr/^emerg no "ssl_certificate_key" is defined for /;

my @cases = (
	'mail certificate, no key, plain server',
	"mail { $auth ssl_certificate a.pem;"
	. ' server { listen 127.0.0.1:8143; protocol imap; } }', 'ok',
	'server certificate, no key, plain server',
	"mail { $auth server { listen 127.0.0.1:8143; protocol imap;"
	. ' ssl_certificate a.pem; } }', 'ok',
	'mail starttls on, server starttls off, no key',
	"mail { $auth starttls on; ssl_certificate a.pem;"
	. ' server { listen 127.0.0.1:8143; protocol imap; starttls off; } }', 'ok',
	'other TLS settings in a plain server',
	"mail { $auth ssl_certificate a.pem; $skipped"
	. ' server { listen 127.0.0.1:8025; protocol smtp; } }', 'ok',
	'other TLS settings with a key in a plain server',
	"mail { $auth server { listen 127.0.0.1:8025; protocol smtp;"
	. " ssl_certificate a.pem; ssl_certificate_key a.key; $skipped } }", 'ok',
	'listen ssl, no key',
	"mail { $auth ssl_certificate a.pem;"
	. ' server { listen 127.0.0.1:8993 ssl; protocol imap; } }', $no_key,
	'starttls on, no key',
	"mail { $auth server { listen 127.0.0.1:8143; protocol imap;"
	. ' starttls on; ssl_certificate a.pem; } }', $no_key,
	'mail starttls only, no key',
	"mail { $auth starttls only;"
	. ' server { listen 127.0.0.1:8143; protocol imap; ssl_certificate a.pem; } }', $no_key,
	'listen ssl, no key, verify client without a CA',
	"mail { $auth ssl_certificate a.pem; ssl_verify_client on;"
	. ' server { listen 127.0.0.1:8993 ssl; protocol imap; } }', $no_key,
);

my @ways = $twinx ? ('-t', 'check', 'check --offline') : ('-t');

$t->plan(@cases / 3 * @ways);

for (my $i = 0; $i < @cases; $i += 3) {
	my ($name, $block, $want) = @cases[$i .. $i + 2];
	for my $way (@ways) {
		my $got = said($t, $block, $way);
		if (ref $want) {
			like($got, $want, "$way, $name");
		} else {
			is($got, $want, "$way, $name");
		}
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
	for (1 .. 500) {
		if (waitpid($pid, WNOHANG) != 0) {
			$status = $?;
			last;
		}
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";

	my $err = $t->read_file('test.err');
	my $out = $t->read_file('test.out');
	return 'ok' if $way eq '-t' && $err =~ /test is successful/;
	if ($way ne '-t' && defined $status && $status == 0) {
		my @said = grep { !/^read / && !/" not loaded$/ } split /\n/, $out;
		return @said ? "noted @said" : 'ok';
	}
	$err =~ s/\Q$d\E\/?/D\//g;
	return "emerg $1" if $way ne '-t' && $err =~ /^twinx: (.*?)(?: in \S+:\d+)?$/m;
	return $err =~ /\[(emerg|warn)\] (?:\d+#\d+: )?(.*?)(?: in \S+:\d+)?$/m ? "$1 $2" : $err;
}
