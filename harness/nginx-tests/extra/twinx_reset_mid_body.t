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

my $t = Test::Nginx->new()->has(qw/http http_v2 http_v3 proxy cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    log_format reset '$uri|$status|$request|$request_length|$body_bytes_sent|$bytes_sent|$upstream_status|$request_completion|';

    access_log off;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        listen       127.0.0.1:8080 http2;
        server_name  localhost;

        access_log %%TESTDIR%%/reset.log reset;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }

        location /unbuffered {
            proxy_pass http://127.0.0.1:8081;
            proxy_request_buffering off;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8081/next;
        }

        location /next {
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

$t->run()->plan(1);

for my $where ('buffered', 'unbuffered') {
	for my $length (undef, 10) {
		for my $sent ('', 'abc') {
			my $path = "/$where/" . ($length || 'none') . "/$sent";
			h2("$path/h2", $length, $sent);
			h3("$path/h3", $length, $sent);
			h1("$path/h1", $length, $sent);
		}
	}
}

select undef, undef, undef, 0.3;

$t->stop();

print STDERR $t->read_file('reset.log');
ok(1);

sub fields {
	my ($path, $length) = @_;
	return [
		{ name => ':method', value => 'POST' },
		{ name => ':scheme', value => 'https' },
		{ name => ':path', value => $path },
		{ name => ':authority', value => 'localhost' },
		defined $length
			? { name => 'content-length', value => $length } : ()];
}

sub h2 {
	my ($path, $length, $sent) = @_;
	my $s = Test::Nginx::HTTP2->new();
	my $sid = $s->new_stream({ body_more => 1,
		headers => fields($path, $length) });
	$s->h2_body($sent, { body_more => 1 }) if $sent;
	select undef, undef, undef, 0.1;
	$s->h2_rst($sid, 8);
	select undef, undef, undef, 0.1;
	$s->h2_ping('SYNC');
	$s->read(all => [{ type => 'PING' }], wait => 0.5);
}

sub h3 {
	my ($path, $length, $sent) = @_;
	my $s = Test::Nginx::HTTP3->new();
	my $sid = $s->new_stream({ body_more => 1,
		headers => fields($path, $length) });
	$s->h3_body($sent, $sid, { body_more => 1 }) if $sent;
	select undef, undef, undef, 0.1;
	$s->reset_stream($sid, 0x010c);
	my $frames = $s->read(all => [{ type => 'RESET_STREAM' }], wait => 0.5);
	print STDERR "$path: " . join(' ', map { $_->{type}
		. (defined $_->{code} ? " $_->{code}" : '') } @$frames), "\n";
}

sub h1 {
	my ($path, $length, $sent) = @_;
	my $s = http("POST $path HTTP/1.1\r\nHost: localhost\r\n"
		. ($length ? "Content-Length: $length\r\n\r\n$sent"
			: "Transfer-Encoding: chunked\r\n\r\n"
			. ($sent ? "3\r\nabc\r\n" : '')), start => 1);
	select undef, undef, undef, 0.1;
	close $s;
}
