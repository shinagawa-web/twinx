#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the uwsgi store and TLS
# directives of #742 (group B of #724, plan #736). Two uwsgi responders are
# written here. One speaks plain uwsgi and answers with a count of the
# requests it answered: uwsgi_store keeps the answer in a file that later
# requests are served from, and uwsgi_store_access sets that file's mode. The
# other speaks uwsgi over TLS 1.2 (suwsgi://), takes two suites, and answers
# with the suite the handshake chose: uwsgi_ssl_ciphers changes that suite, or
# leaves no common one (502).
# The other names of #742 (uwsgi_ssl_certificate_cache, uwsgi_ssl_crl,
# uwsgi_ssl_protocols, uwsgi_ssl_server_name, uwsgi_ssl_verify_depth) twinx
# already accepts, so this file does not test them.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;
use IO::Socket::SSL;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl uwsgi/)
	->has_daemon('openssl');

# each row: the directive, what its location sets besides uwsgi_pass, the
# status and the body (undef: not compared); the location is /<n>/ for the
# row's index n, and passes to the TLS responder

my @rows = (
	[ 'uwsgi_ssl_ciphers (defaults)', '', 200, undef ],
	[ 'uwsgi_ssl_ciphers aes128',
		'uwsgi_ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;',
		200, 'cipher:ECDHE-RSA-AES128-GCM-SHA256' ],
	[ 'uwsgi_ssl_ciphers aes256',
		'uwsgi_ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;',
		200, 'cipher:ECDHE-RSA-AES256-GCM-SHA384' ],
	[ 'uwsgi_ssl_ciphers client order',
		'uwsgi_ssl_ciphers '
		. 'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384;',
		200, 'cipher:ECDHE-RSA-AES128-GCM-SHA256' ],
	[ 'uwsgi_ssl_ciphers no common suite',
		'uwsgi_ssl_ciphers ECDHE-RSA-CHACHA20-POLY1305;', 502, undef ],
);

my $locations = '';
for my $n (0 .. $#rows) {
	$locations .= "        location /$n/ {\n"
		. "            uwsgi_pass suwsgi://127.0.0.1:8081;\n"
		. ($rows[$n][1] ? "            $rows[$n][1]\n" : '')
		. "        }\n";
}

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;

        # the locations share one server address, and so the session the
        # first handshake saved; each row needs a full handshake of its own
        uwsgi_ssl_session_reuse off;

$locations
        location /store/ {
            try_files \$uri \@store;
        }

        location \@store {
            uwsgi_pass 127.0.0.1:8082;
            uwsgi_store on;
        }

        location /nostore/ {
            try_files \$uri \@nostore;
        }

        location \@nostore {
            uwsgi_pass 127.0.0.1:8082;
        }

        location /path/ {
            try_files /kept\$uri \@path;
        }

        location \@path {
            uwsgi_pass 127.0.0.1:8082;
            uwsgi_store \$document_root/kept\$uri;
        }

        location /access/ {
            uwsgi_pass 127.0.0.1:8082;
            uwsgi_store on;
            uwsgi_store_access user:rw group:rw all:r;
        }
    }
}

END

my $d = $t->testdir();
mkdir("$d/$_") for qw/store nostore path kept access/;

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
	or die "Can't create certificate for localhost: $!\n";

$t->run_daemon(\&uwsgi_daemon, port(8081), $d);
$t->run_daemon(\&uwsgi_daemon, port(8082));
$t->run()->plan(@rows + (grep { defined $_->[3] } @rows) + 7);

$t->waitforsocket('127.0.0.1:' . port($_)) for 8081, 8082;

###############################################################################

# uwsgi_ssl_ciphers

for my $n (0 .. $#rows) {
	my ($name, undef, $status, $body) = @{$rows[$n]};

	my $r = http_get("/$n/");

	like($r, qr!^HTTP/1\.1 $status !, "$name status");

	next unless defined $body;

	is(body($r), $body, "$name body");
}

# uwsgi_store: the second request is served from the stored file

my $first = body(http_get('/store/file'));
like($first, qr/^count:\d+$/, 'store first');
is(body(http_get('/store/file')), $first, 'store');
isnt(body(http_get('/nostore/file')), body(http_get('/nostore/file')),
	'no store');

# uwsgi_store with a path: the file is kept where the path says

my $kept = body(http_get('/path/file'));
is(body(http_get('/path/file')), $kept, 'store path');
ok(-f "$d/kept/path/file", 'store path file');

# uwsgi_store_access

http_get('/access/file');
is(sprintf('%04o', (stat("$d/store/file"))[2] & 07777), '0600',
	'store access default');
is(sprintf('%04o', (stat("$d/access/file"))[2] & 07777), '0664',
	'store access');

###############################################################################

sub body {
	my ($r) = @_;
	my ($b) = ($r // '') =~ /\x0d\x0a\x0d\x0a(.*)\z/s;
	return $b // 'none';
}

###############################################################################

# read the uwsgi request (a 4-byte header and the vars; nginx sends no body
# here) and answer: over TLS, when $dir holds the certificate, with the suite
# the handshake chose; in plain uwsgi with a count of the requests answered

sub uwsgi_daemon {
	my ($port, $dir) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	my $count = 0;

	while (my $client = $server->accept()) {
		if (defined $dir) {
			IO::Socket::SSL->start_SSL($client,
				SSL_server => 1,
				SSL_cert_file => "$dir/localhost.crt",
				SSL_key_file => "$dir/localhost.key",
				SSL_version => 'TLSv1_2',
				SSL_cipher_list => 'ECDHE-RSA-AES256-GCM-SHA384:'
					. 'ECDHE-RSA-AES128-GCM-SHA256',
				# the client's order decides, as nginx's default does
				SSL_honor_cipher_order => 0,
			) or next;
		}

		my $h = readn($client, 4);
		next unless defined $h;
		my (undef, $size) = unpack('Cv', $h);
		next unless defined readn($client, $size);

		my $body = defined $dir ? 'cipher:' . $client->get_cipher()
			: 'count:' . ++$count;

		print $client "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n"
			. $body;

		close $client;
	}
}

sub readn {
	my ($s, $n) = @_;
	my $buf = '';
	while (length $buf < $n) {
		my $got = $s->sysread($buf, $n - length $buf, length $buf);
		return undef unless $got;
	}
	return $buf;
}

###############################################################################
