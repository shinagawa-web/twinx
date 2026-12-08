#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/mail mail_ssl imap socket_ssl/)
	->has_daemon('openssl');

plan(skip_all => 'no Linux KTLS') unless -r '/proc/net/tls_stat';

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/mail/auth;
    ssl_certificate      localhost.crt;
    ssl_certificate_key  localhost.key;

    server {
        listen     127.0.0.1:8993 ssl;
        protocol   imap;
        ssl_conf_command Options KTLS;
    }

    server {
        listen     127.0.0.1:8994 ssl;
        protocol   imap;
    }

    server {
        listen     127.0.0.1:8143;
        protocol   imap;
        starttls   on;
        ssl_conf_command Options KTLS;
    }

    server {
        listen     127.0.0.1:8144;
        protocol   imap;
        starttls   on;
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

my $d = $t->testdir();

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

$t->try_run('no ssl_conf_command')->plan(8);

for my $case (['implicit TLS', 8993, 8994, \&implicit],
	['STARTTLS', 8143, 8144, \&starttls])
{
	my ($name, $on, $off, $talk) = @$case;

	my $before = tls_stat();
	my ($ktls, $open) = $talk->($on);
	my $after = settle($before);

	ok(defined $ktls && $ktls =~ /^3 OK/m, "$name ktls dialogue");
	cmp_ok(delta($before, $open, 'TlsCurrTxSw'), '>', 0,
		"$name TlsCurrTxSw while open");
	is(join(',', map { delta($before, $after, $_) > 0 ? 1 : 0 }
		qw/TlsTxSw TlsRxSw/), '1,1', "$name KTLS counters rose");

	$before = tls_stat();
	my ($plain) = $talk->($off);
	$after = settle($before);

	is(join(',', $plain // '', map { delta($before, $after, $_) }
		qw/TlsTxSw TlsRxSw/), join(',', $ktls // '', 0, 0),
		"$name same dialogue, no KTLS counters");
}

sub implicit {
	my ($port) = @_;
	my $s = IO::Socket::SSL->new(
		PeerAddr => '127.0.0.1:' . port($port),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
	) or return (undef, tls_stat());
	return dialogue($s, getline($s));
}

sub starttls {
	my ($port) = @_;
	my $s = IO::Socket::INET->new(
		PeerAddr => '127.0.0.1:' . port($port),
	) or return (undef, tls_stat());
	my $text = getline($s);
	print $s "1 STARTTLS\r\n";
	$text .= lines($s, '1');
	IO::Socket::SSL->start_SSL($s,
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
	) or return (undef, tls_stat());
	return dialogue($s, $text);
}

sub dialogue {
	my ($s, $text) = @_;
	print $s "2 CAPABILITY\r\n";
	$text .= lines($s, '2');
	my $open = tls_stat();
	print $s "3 LOGOUT\r\n";
	$text .= lines($s, '3');
	close $s;
	return ($text, $open);
}

sub getline {
	my ($s) = @_;
	local $SIG{ALRM} = sub { die "timeout\n" };
	my $line = eval { alarm(5); my $l = <$s>; alarm(0); $l };
	alarm(0);
	return $line // '';
}

sub lines {
	my ($s, $tag) = @_;
	my $text = '';
	while (1) {
		my $line = getline($s);
		last if $line eq '';
		$text .= $line;
		last if $line =~ /^\Q$tag\E /;
	}
	return $text;
}

sub tls_stat {
	my %stat;
	open my $fh, '<', '/proc/net/tls_stat' or return \%stat;
	while (<$fh>) {
		$stat{$1} = $2 if /^(\w+)\s+(\d+)/;
	}
	close $fh;
	return \%stat;
}

sub delta {
	my ($before, $after, $key) = @_;
	return ($after->{$key} // 0) - ($before->{$key} // 0);
}

sub settle {
	my ($before) = @_;
	my $stat = tls_stat();
	for (1 .. 50) {
		last if delta($before, $stat, 'TlsCurrTxSw') <= 0
			&& delta($before, $stat, 'TlsCurrRxSw') <= 0;
		select undef, undef, undef, 0.1;
		$stat = tls_stat();
	}
	return $stat;
}
