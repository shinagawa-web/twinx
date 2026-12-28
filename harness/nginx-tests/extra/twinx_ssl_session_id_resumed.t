#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use Socket qw/ CRLF /;

my $t = Test::Nginx->new()
	->has(qw/http http_ssl rewrite stream stream_ssl stream_return/)
	->has(qw/socket_ssl/)->has_daemon('openssl')
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;

    server {
        listen       127.0.0.1:8443 ssl;
        ssl_session_cache shared:SSL:1m;
        return 200 "id:$ssl_session_id:$ssl_session_reused:";
    }

    server {
        listen       127.0.0.1:8444 ssl;
        ssl_session_cache off;
        return 200 "id:$ssl_session_id:$ssl_session_reused:";
    }

    server {
        listen       127.0.0.1:8445 ssl;
        ssl_session_cache shared:SSL:1m;
        ssl_session_tickets off;
        return 200 "id:$ssl_session_id:$ssl_session_reused:";
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;

    server {
        listen       127.0.0.1:8446 ssl;
        ssl_session_cache shared:STREAM:1m;
        return "id:$ssl_session_id:$ssl_session_reused:";
    }

    server {
        listen       127.0.0.1:8447 ssl;
        ssl_session_cache off;
        return "id:$ssl_session_id:$ssl_session_reused:";
    }

    server {
        listen       127.0.0.1:8448 ssl;
        ssl_session_cache shared:STREAM:1m;
        ssl_session_tickets off;
        return "id:$ssl_session_id:$ssl_session_reused:";
    }
}

EOF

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
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

$t->plan(36)->run();

my @ports = (
	[ 8443, 'http, shared cache', 1 ],
	[ 8444, 'http, tickets', 1 ],
	[ 8445, 'http, no tickets', 0 ],
	[ 8446, 'stream, shared cache', 1 ],
	[ 8447, 'stream, tickets', 1 ],
	[ 8448, 'stream, no tickets', 0 ],
);

my $id = qr/[0-9a-f]{64}/;

foreach my $test (@ports) {
	my ($port, $name, $tickets) = @$test;

	my ($full, $ses) = get($port, 0x0304);
	my ($first, $next) = get($port, 0x0304, $ses);
	my ($second) = get($port, 0x0304, $next);

	like("$full $first $second", qr/^$id:\. $id:r $id:r$/,
		"$name, TLSv1.3");
	isnt(substr($first, 0, 64), substr($full, 0, 64),
		"$name, TLSv1.3, new id when resumed");
	isnt(substr($second, 0, 64), substr($first, 0, 64),
		"$name, TLSv1.3, new id when resumed again");

	($full, $ses) = get($port, 0x0303);
	($first, $next) = get($port, 0x0303, $ses);
	($second) = get($port, 0x0303, $next);

	like($full, $tickets ? qr/^:\.$/ : qr/^$id:\.$/, "$name, TLSv1.2");
	like($first, $tickets ? qr/^$id:r$/ : qr/^\Q@{[substr($full, 0, 64)]}\E:r$/,
		"$name, TLSv1.2, id when resumed");
	is($second, $first, "$name, TLSv1.2, same id when resumed again");
}

sub get {
	my ($port, $version, $ses) = @_;
	my ($reply, $new) = ('');

	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		local $SIG{PIPE} = sub { die "sigpipe\n" };
		alarm(8);

		my $s = IO::Socket::INET->new('127.0.0.1:' . port($port))
			or die "Can't connect to nginx: $!\n";

		my $ctx = Net::SSLeay::CTX_new()
			or die "Can't create SSL context\n";
		Net::SSLeay::CTX_set_min_proto_version($ctx, $version);
		Net::SSLeay::CTX_set_max_proto_version($ctx, $version);

		my $ssl = Net::SSLeay::new($ctx)
			or die "Can't create SSL connection\n";
		Net::SSLeay::set_session($ssl, $ses) if defined $ses;
		Net::SSLeay::set_fd($ssl, fileno($s));
		Net::SSLeay::connect($ssl) == 1
			or die "Can't connect with SSL\n";

		Net::SSLeay::write($ssl, "GET / HTTP/1.0" . CRLF . CRLF)
			if $port < 8446;

		while (1) {
			my $got = Net::SSLeay::read($ssl);
			last unless defined $got && length $got;
			$reply .= $got;
		}

		$new = Net::SSLeay::get1_session($ssl);

		alarm(0);
	};
	alarm(0);
	Test::Nginx::log_core('||', "died: $@") if $@;

	Test::Nginx::log_core('||', $reply);
	return ($reply =~ /id:(.*):$/ ? $1 : '', $new);
}
