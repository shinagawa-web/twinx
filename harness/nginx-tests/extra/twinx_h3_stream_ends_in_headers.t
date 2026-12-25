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

    log_format head '$server_name "$request" $status $request_length $bytes_sent';
    access_log %%TESTDIR%%/head.log head;

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        location / {
            return 204;
        }

        location /body {
            proxy_pass http://127.0.0.1:8081/;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  sni;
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

$t->plan(9)->run();

my $refused = 'reset 0x102, next 204, in flight 204';

is(request(1), $refused, 'end after the type');
is(request(2), $refused, 'end after the length');
is(request(5), $refused, 'end before a field');
is(request(100), $refused, 'end after fields');
is(request(100, 1), $refused, 'end in a packet of its own');
is(request(5, 0, 'sni'), $refused, 'end before a field, sni');

$t->stop();

my @lines = grep { / 400 / } split /\n/, $t->read_file('head.log');
is_deeply(\@lines, ['localhost "-" 400 1 0', 'localhost "-" 400 2 0',
	'localhost "-" 400 5 0', 'localhost "POST / HTTP/3.0" 400 100 0',
	'localhost "POST / HTTP/3.0" 400 100 0', 'sni "-" 400 5 0'],
	'access log');

my $line = qr/\[info\] \S+ \*\d+ client prematurely closed connection while/;
$line = qr/$line reading client request, client: 127.0.0.1, server: (?:localhost|sni)/;
my $log = $t->read_file('error.log');
my $bare = () = $log =~ /$line$/mg;
my $asked = () = $log =~ /$line, request: "POST \/ HTTP\/3.0"$/mg;
is($bare, 4, 'error log, no field read');
is($asked, 2, 'error log, fields read');

sub request {
	my ($len, $apart, $sni) = @_;
	my $s = Test::Nginx::HTTP3->new(8980, sni => $sni || 'localhost');
	my $body = headers($s, '/body');
	$s->raw_write($s->build_stream($body, sid => 0, start => 1));

	my $data = substr(headers($s, '/', ['x-a', 'a'],
		['x-long', 'x' x 300]), 0, $len);
	$s->raw_write($s->build_stream($data, sid => 4, start => $apart));
	if ($apart) {
		select undef, undef, undef, 0.2;
		$s->raw_write($s->build_stream('', sid => 4, offset => $len));
	}
	my $frames = $s->read(all => [{ sid => 4, type => 'RESET_STREAM' }],
		wait => 1);
	my $result = answer($frames, 4);

	$s->{requests} = 2;
	my $sid = $s->new_stream({ path => '/' }, 8);
	$frames = $s->read(all => [{ sid => $sid, fin => 1 }], wait => 2);
	$result .= ', next ' . answer($frames, $sid);

	$s->raw_write($s->build_stream("\x00\x02ab", sid => 0,
		offset => length($body)));
	$frames = $s->read(all => [{ sid => 0, fin => 1 }], wait => 2);
	return "$result, in flight " . answer($frames, 0);
}

sub headers {
	my ($s, $path, @more) = @_;
	my $block = "\x00\x00";
	$block .= Test::Nginx::HTTP3::qpack($s, @$_) foreach
		[':method', 'POST'], [':scheme', 'https'], [':path', $path],
		[':authority', 'localhost'], @more;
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
		return $frame->{headers}{':status'}
			if $frame->{type} eq 'HEADERS';
	}
	return 'nothing';
}
