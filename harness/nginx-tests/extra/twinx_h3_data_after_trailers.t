#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v3 proxy rewrite cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        location / {
            return 204;
        }

        location /body {
            add_header X-Body $request_body always;
            proxy_pass http://127.0.0.1:8081/;
        }

        location /stream {
            proxy_request_buffering off;
            proxy_http_version 1.1;
            proxy_pass http://127.0.0.1:8081/;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 "ok";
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

$t->plan(9)->run();

my $data = "\x00\x02ab";
my $trailers = "\x01\x02\x00\x00";
my $late = "\x00\x02cd";

is(request('/body', undef, $data . $trailers), '200 ab, next 204',
	'trailers alone');
is(request('/body', undef, $data . $trailers . $late), '200 ab, next 204',
	'data after trailers');
is(request('/body', 2, $data . $trailers . $late), '200 ab, next 204',
	'data after trailers, length without it');
is(request('/body', 4, $data . $trailers . $late), '400, next 204',
	'data after trailers, length with it');
is(request('/body', 2, $data . $trailers . $late . $trailers . $late),
	'200 ab, next 204', 'data after second trailers');
is(request('/body', 2, $data . $trailers, 1), '200 ab, next 204',
	'trailers in a stream left open');
is(request('/body', undef, $data . $trailers . $late, 1), '200 ab, next 204',
	'data after trailers in a stream left open');
is(request('/stream', 2, $data . $trailers . $late), '200, next 204',
	'data after trailers, unbuffered');
is(request('/stream', 4, $data . $trailers . $late), '400, next 204',
	'data after trailers, unbuffered, length with it');

sub request {
	my ($path, $length, $body, $open) = @_;
	my $s = Test::Nginx::HTTP3->new(8980);
	$s->raw_write($s->build_stream(headers($s, $path, $length) . $body,
		sid => 0, start => $open));

	my $frames = $s->read(all => [{ sid => 0, fin => 1 }], wait => 2);
	my $first = answer($frames, 0);
	$s->{requests} = 1;
	my $sid = $s->new_stream({ path => '/' }, 4);
	$frames = $s->read(all => [{ sid => $sid, fin => 1 }], wait => 2);
	return "$first, next " . answer($frames, $sid);
}

sub headers {
	my ($s, $path, $length) = @_;
	my @fields = ([':method', 'POST'], [':scheme', 'https'],
		[':path', $path], [':authority', 'localhost']);
	push @fields, ['content-length', $length] if defined $length;
	my $block = "\x00\x00";
	$block .= Test::Nginx::HTTP3::qpack($s, @$_) foreach @fields;
	return "\x01" . Test::Nginx::HTTP3::build_int(length($block)) . $block;
}

sub answer {
	my ($frames, $sid) = @_;
	foreach my $frame (@$frames) {
		return sprintf('close 0x%x', $frame->{error})
			if $frame->{type} eq 'CONNECTION_CLOSE';
		next unless defined $frame->{sid} && $frame->{sid} == $sid;
		return sprintf('reset 0x%x', $frame->{code})
			if $frame->{type} eq 'RESET_STREAM';
		next unless $frame->{type} eq 'HEADERS';
		my $body = $frame->{headers}{'x-body'};
		return $frame->{headers}{':status'}
			. (defined $body ? " $body" : '');
	}
	return 'nothing';
}
