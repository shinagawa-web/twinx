#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the mail options of #767
# (group B of #724, plan #736). Each directive is set in a mail server of its
# own, beside a server with the defaults to compare with:
#
#   imap_client_buffer  a LOGIN longer than the buffer is refused
#   proxy_buffer        a backend greeting longer than the buffer ends the
#                       session with an internal server error
#   timeout             an idle client is closed when it runs out
#   auth_http_timeout   an auth_http server that never answers ends the
#                       session with an internal server error
#   pop3_capabilities   CAPA lists the capabilities given
#   smtp_capabilities   EHLO lists the capabilities given
#
# The IMAP backend is this script; its greeting is longer than 64 bytes. The
# auth_http server that never answers is this script too: it accepts
# connections and holds them.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Select;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::IMAP;
use Test::Nginx::POP3;
use Test::Nginx::SMTP;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/mail imap pop3 smtp http/)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    proxy_pass_error_message  off;
    auth_http  http://127.0.0.1:8080/mail/auth;

    # the defaults
    server {
        listen     127.0.0.1:8143;
        protocol   imap;
    }

    server {
        listen     127.0.0.1:8145;
        protocol   imap;
        proxy_buffer  64;
    }

    server {
        listen     127.0.0.1:8146;
        protocol   imap;
        imap_client_buffer  64;
    }

    server {
        listen     127.0.0.1:8147;
        protocol   imap;
        timeout    1s;
    }

    server {
        listen     127.0.0.1:8148;
        protocol   imap;
        auth_http  http://127.0.0.1:8081/mail/auth;
        auth_http_timeout  1s;
    }

    server {
        listen     127.0.0.1:8149;
        protocol   imap;
        auth_http  http://127.0.0.1:8081/mail/auth;
    }

    server {
        listen     127.0.0.1:8110;
        protocol   pop3;
        pop3_capabilities  TOP USER X-TWINX;
    }

    server {
        listen     127.0.0.1:8025;
        protocol   smtp;
        smtp_capabilities  "SIZE 1000" X-TWINX;
    }
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location = /mail/auth {
            add_header Auth-Status OK;
            add_header Auth-Server 127.0.0.1;
            add_header Auth-Port %%PORT_8144%%;
            return 204;
        }
    }
}

EOF

$t->run_daemon(\&long_greeting_daemon);
$t->run_daemon(\&holding_daemon);
$t->run()->plan(11);

$t->waitforsocket('127.0.0.1:' . port(8144));
$t->waitforsocket('127.0.0.1:' . port(8081));

###############################################################################

sub imap {
	my ($port) = @_;
	my $s = Test::Nginx::IMAP->new(PeerAddr => '127.0.0.1:' . port($port));
	$s->read();
	return $s;
}

# imap_client_buffer

my $login = 'a01 LOGIN test@example.com ' . ('x' x 100);

my $s = imap(8143);
$s->send($login);
$s->check(qr/^a01 OK/, 'imap_client_buffer default: long command answered');

$s = imap(8146);
$s->send($login);
$s->check(qr/BAD/, 'imap_client_buffer 64: long command refused');

# proxy_buffer

$s = imap(8143);
$s->send('a01 LOGIN test@example.com secret');
$s->check(qr/^a01 OK/, 'proxy_buffer default: long backend greeting passes');

$s = imap(8145);
$s->send('a01 LOGIN test@example.com secret');
$s->check(qr/internal server error/i,
	'proxy_buffer 64: long backend greeting is an error');

# timeout

$s = imap(8143);
ok(!$s->can_read(2), 'timeout default: idle client kept');

$s = imap(8147);
ok($s->can_read(4), 'timeout 1s: idle client closed');
is($s->read(), undef, 'timeout 1s: closed without an answer');

# auth_http_timeout

$s = imap(8148);
$s->send('a01 LOGIN test@example.com secret');
$s->check(qr/internal server error/i,
	'auth_http_timeout 1s: silent auth_http is an error');

$s = imap(8149);
$s->send('a01 LOGIN test@example.com secret');
ok(!$s->can_read(3), 'auth_http_timeout default: still waiting');

# pop3_capabilities

$s = Test::Nginx::POP3->new(PeerAddr => '127.0.0.1:' . port(8110));
$s->read();
$s->send('CAPA');
my $capa = '';
while (defined(my $line = $s->read())) {
	$capa .= $line;
	last if $line =~ /^\.\x0d?$/;
}
like($capa, qr/^X-TWINX\x0d?$/m, 'pop3_capabilities: CAPA lists it');

# smtp_capabilities

$s = Test::Nginx::SMTP->new(PeerAddr => '127.0.0.1:' . port(8025));
$s->read();
$s->send('EHLO example.com');
my $ehlo = '';
while (defined(my $line = $s->getline())) {
	$ehlo .= $line;
	last if $line =~ /^250 /;
}
like($ehlo, qr/^250[ -]X-TWINX\x0d?$/m, 'smtp_capabilities: EHLO lists it');

###############################################################################

# an IMAP backend as Test::Nginx::IMAP's, with a greeting longer than 64 bytes

sub long_greeting_daemon {
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => '127.0.0.1:' . port(8144),
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	while (my $client = $server->accept()) {
		$client->autoflush(1);
		print $client '* OK ' . ('x' x 200) . CRLF;

		while (<$client>) {
			Test::Nginx::log_core('||', $_);

			while (m/{(\d+)}\x0d?$/) {
				print $client '+ ' . CRLF;
				$client->sysread(my $buf, $1);
				Test::Nginx::log_core('||', $buf);
				$_ .= $buf;
				$buf = <$client>;
				Test::Nginx::log_core('||', $buf);
				$_ .= $buf;
			}

			my $tag = '';

			$tag = $1 if m/^(\S+)/;
			s/^(\S+)\s+//;

			if (/^logout/i) {
				print $client $tag . ' OK logout ok' . CRLF;
			} elsif (/^login /i) {
				print $client $tag . ' OK login ok' . CRLF;
			} else {
				print $client $tag . ' ERR unknown command' . CRLF;
			}
		}

		close $client;
	}
}

# an auth_http server that accepts connections and never answers

sub holding_daemon {
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => '127.0.0.1:' . port(8081),
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	my @held;

	while (my $client = $server->accept()) {
		push @held, $client;
	}
}

###############################################################################
