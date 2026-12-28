#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/stream stream_return stream_ssl socket_ssl/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen      127.0.0.1:8443 ssl;
        return      "[$ssl_session_reused]";
        ssl_session_cache shared:S:1m;
        ssl_session_tickets off;
        ssl_session_timeout 3s;
    }

    server {
        listen      127.0.0.1:8444 ssl;
        return      "[$ssl_session_reused]";
        ssl_session_ticket_key ticket.key;
    }

    server {
        listen      127.0.0.1:8445 ssl;
        return      "[$ssl_session_reused]";
        ssl_session_ticket_key ticket.key;
    }

    server {
        listen      127.0.0.1:8446 ssl;
        return      "[$ssl_session_reused]";
    }

    server {
        listen      127.0.0.1:8447 ssl;
        return      "ok";
        ssl_ecdh_curve secp384r1;
    }

    server {
        listen      127.0.0.1:8448 ssl;
        return      "ok";
        ssl_dhparam dhparam.pem;
    }

    server {
        listen      127.0.0.1:8449 ssl;
        return      "ok";
        ssl_certificate_compression on;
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
	or die "Can't create certificate: $!\n";

system("openssl dhparam -dsaparam -out $d/dhparam.pem 2048 >>$d/openssl.out 2>&1") == 0
	or die "Can't create DH parameters: $!\n";

$t->write_file('ticket.key', '1' x 80);

$t->run()->plan(12);

my %r = get(8443);
is($r{body}, '[.]', 'ssl_session_timeout first');
is({ get(8443, $r{session}) }->{body}, '[r]', 'ssl_session_timeout in time');
select undef, undef, undef, 4.5;
is({ get(8443, $r{session}) }->{body}, '[.]', 'ssl_session_timeout expired');

%r = get(8444);
is({ get(8444, $r{session}) }->{body}, '[r]', 'ssl_session_ticket_key same server');
is({ get(8445, $r{session}) }->{body}, '[r]', 'ssl_session_ticket_key same key');
is({ get(8446, $r{session}) }->{body}, '[.]', 'ssl_session_ticket_key other key');

is({ get(8447, undef, 'secp384r1') }->{body}, 'ok', 'ssl_ecdh_curve listed');
is({ get(8447, undef, 'prime256v1') }->{body}, '', 'ssl_ecdh_curve not listed');

is({ get(8448) }->{body}, 'ok', 'ssl_dhparam');

my $compressed = messages(8449);
like($compressed, qr/^ok/m, 'ssl_certificate_compression on: answers');
like($compressed, qr/^<<< .*, CompressedCertificate$/m,
	'ssl_certificate_compression on: certificate compressed');
like(messages(8446), qr/^<<< .*, Certificate$/m,
	'ssl_certificate_compression off: certificate not compressed');

sub messages {
	my ($port) = @_;
	my $address = '127.0.0.1:' . port($port);
	return `timeout 8 openssl s_client -connect $address -tls1_3 -msg -ign_eof </dev/null 2>/dev/null`;
}

sub get {
	my ($port, $ses, $groups) = @_;
	my %r = (body => '');

	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		local $SIG{PIPE} = sub { die "sigpipe\n" };
		alarm(8);

		my $s = IO::Socket::INET->new('127.0.0.1:' . port($port))
			or die "Can't connect to nginx: $!\n";

		my $ctx = Net::SSLeay::CTX_new()
			or die "Can't create SSL context\n";
		Net::SSLeay::CTX_set_min_proto_version($ctx, 0x0303);
		Net::SSLeay::CTX_set_max_proto_version($ctx, 0x0303);
		if (defined $groups) {
			my $set = Net::SSLeay->can('CTX_set1_groups_list')
				|| Net::SSLeay->can('CTX_set1_curves_list')
				or die "Can't set groups\n";
			$set->($ctx, $groups) or die "Can't set groups\n";
			Net::SSLeay::CTX_set_cipher_list($ctx, 'ECDHE')
				or die "Can't set ciphers\n";
		}

		my $ssl = Net::SSLeay::new($ctx)
			or die "Can't create SSL connection\n";
		Net::SSLeay::set_session($ssl, $ses) if defined $ses;
		Net::SSLeay::set_fd($ssl, fileno($s));
		Net::SSLeay::connect($ssl) == 1
			or die "Can't connect with SSL\n";

		while (1) {
			my $got = Net::SSLeay::read($ssl);
			last unless defined $got && length $got;
			$r{body} .= $got;
		}

		$r{session} = Net::SSLeay::get1_session($ssl);

		alarm(0);
	};
	alarm(0);
	Test::Nginx::log_core('||', "died: $@") if $@;

	return %r;
}
