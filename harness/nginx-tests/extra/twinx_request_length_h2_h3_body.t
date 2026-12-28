#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http http_v2 http_v3 proxy rewrite cryptx/)
	->has_daemon('openssl')
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    log_format length $request_length;

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        http2 on;

        access_log %%TESTDIR%%/length.log length;

        client_body_buffer_size 1k;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }

        location /pipe {
            proxy_request_buffering off;
            proxy_http_version 1.1;
            proxy_pass http://127.0.0.1:8081;
        }

        location /skip {
            return 204;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        access_log off;

        location / {
            proxy_pass http://127.0.0.1:8082;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        access_log off;

        location / {
            return 204;
        }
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

my @cases;

for my $version (2, 3) {
	for my $path ('/body', '/pipe') {
		for my $declared (1, 0) {
			push @cases, [$version, $path, $declared, @$_]
				for [10], [3, 3, 4], [100, 1000, 900];
		}
	}
}

$t->plan(scalar @cases)->run();

for my $case (@cases) {
	my ($version, $path, $declared, @sizes) = @$case;
	request($version, '/skip', $declared, @sizes);
	request($version, $path, $declared, @sizes);
}

$t->stop();

my @lengths = split /\n/, $t->read_file('length.log');

for my $case (@cases) {
	my ($version, $path, $declared, @sizes) = @$case;
	my ($head, $whole) = splice @lengths, 0, 2;
	my $expected = 0;
	for my $size (@sizes) {
		$expected += $size;
		$expected += $size < 64 ? 2 : 3 if $version == 3;
	}
	is($whole - $head, $expected, "HTTP/$version $path, DATA of @sizes, "
		. ($declared ? 'content-length' : 'no content-length'));
}

sub request {
	my ($version, $path, $declared, @sizes) = @_;

	my $total = 0;
	$total += $_ for @sizes;

	my @headers = (
		{ name => ':method', value => 'POST', mode => 0 },
		{ name => ':scheme', value => 'http', mode => 0 },
		{ name => ':path', value => $path, mode => 2 },
		{ name => ':authority', value => 'localhost', mode => 2 });
	push @headers, { name => 'content-length', value => $total, mode => 2 }
		if $declared;

	my $s = $version == 2
		? Test::Nginx::HTTP2->new() : Test::Nginx::HTTP3->new();
	my $sid = $s->new_stream({ body_more => 1, headers => \@headers });

	if ($path ne '/skip') {
		while (defined(my $size = shift @sizes)) {
			my $more = { body_more => scalar @sizes };
			$version == 2 ? $s->h2_body('x' x $size, $more)
				: $s->h3_body('x' x $size, $sid, $more);
			select undef, undef, undef, 0.05 if @sizes;
		}
	}

	$s->read(all => [{ sid => $sid, fin => 1 }], wait => 2);
}
