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

plan(skip_all => 'no /proc/net/tcp') unless -r '/proc/net/tcp';

my $t = Test::Nginx->new()->has(qw/http http_v3 proxy cryptx/)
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
        listen       127.0.0.1:8080;
        server_name  localhost;

        access_log %%TESTDIR%%/reset.log reset;
        error_page 400 /page;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }

        location = /page {
            return 200 page;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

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

$t->run()->plan(9);

my %lengths = (
	'/buffered/none/h3' => 80,
	'/buffered/none/abc/h3' => 89,
	'/buffered/10/h3' => 97,
	'/buffered/10/abc/h3' => 106,
);

for my $length (undef, 10) {
	for my $sent ('', 'abc') {
		my $path = '/buffered/' . ($length || 'none')
			. ($sent ? "/$sent" : '');
		h3("$path/h3", $length, $sent);
		h1("$path/h1", $length, $sent);
	}
}

h1('/buffered/file', 40000, 'x' x 20000);

select undef, undef, undef, 0.3;

$t->stop();

my %log = map { (split /\|/)[0] => $_ } split /\n/, $t->read_file('reset.log');

for my $path (sort keys %lengths) {
	my $version = $path =~ /h3$/ ? '3.0' : '1.1';
	is($log{$path}, "$path|400|POST $path HTTP/$version|$lengths{$path}|0|0|-||",
		"$path left in its body");
}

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

sub h3 {
	my ($path, $length, $sent) = @_;
	my $s = Test::Nginx::HTTP3->new();
	my $sid = $s->new_stream({ body_more => 1,
		headers => fields($path, $length) });
	$s->h3_body($sent, $sid, { body_more => 1 }) if $sent;
	acknowledged($s, $s->{pn}[0][3]);
	$s->reset_stream($sid, 0x010c);
	$s->read(all => [{ type => 'RESET_STREAM' }], wait => 0.5);
}

sub h1 {
	my ($path, $length, $sent) = @_;
	my $request = "POST $path HTTP/1.1\r\nHost: localhost\r\n"
		. ($length ? "Content-Length: $length\r\n\r\n$sent"
			: "Transfer-Encoding: chunked\r\n\r\n"
			. ($sent ? "3\r\nabc\r\n" : ''));
	$lengths{$path} = length($request);
	my $s = http($request, start => 1);
	taken($s->sockport(), port(8080));
	close $s;
}

sub acknowledged {
	my ($s, $packet) = @_;
	for (1 .. 20) {
		my $frames = $s->read(all => [{ type => 'ACK' }], wait => 5);
		return if grep { $_->{type} eq 'ACK' && $_->{largest} >= $packet }
			@$frames;
		last unless @$frames;
	}
	die "packet $packet was not acknowledged\n";
}

sub taken {
	my ($client, $server) = @_;
	my $socket = sprintf '0100007F:%04X 0100007F:%04X', $server, $client;
	for (1 .. 500) {
		open my $fh, '<', '/proc/net/tcp' or die "Can't open /proc/net/tcp: $!\n";
		return if grep { /: $socket 01 [0-9A-F]+:0{8} / } <$fh>;
		select undef, undef, undef, 0.01;
	}
	die "the request from port $client was not read\n";
}
