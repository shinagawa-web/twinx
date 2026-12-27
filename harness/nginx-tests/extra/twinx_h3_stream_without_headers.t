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

        error_log %%TESTDIR%%/sni.log info;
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

$t->plan(10)->run();

my $refused = 'reset 0x102, next 204, in flight 204';
my $unknown = "\x21\x01\x00";

is(request(''), $refused, 'no byte');
is(request($unknown), $refused, 'unknown frame');
is(request($unknown x 2), $refused, 'unknown frames');
is(request($unknown, 1), $refused, 'unknown frame, end in a packet of its own');
is(request('', 0, 'sni'), $refused, 'no byte, sni');
is(request($unknown, 0, 'sni'), $refused, 'unknown frame, sni');

$t->stop();

my @lines = grep { / 400 / } split /\n/, $t->read_file('head.log');
is_deeply(\@lines, ['localhost "-" 400 3 0', 'localhost "-" 400 6 0',
	'localhost "-" 400 3 0', 'sni "-" 400 3 0'], 'access log');

is(logged($t, 'error.log', 'client closed connection while waiting for '
	. 'request, client: 127.0.0.1, server: 127.0.0.1:' . port(8980)), 2,
	'error log, no byte');
is(logged($t, 'error.log', 'client prematurely closed connection while '
	. 'reading client request, client: 127.0.0.1, server: localhost'), 3,
	'error log, unknown frame');
is(logged($t, 'sni.log', 'client prematurely closed connection while '
	. 'reading client request, client: 127.0.0.1, server: sni'), 1,
	'error log, unknown frame, sni');

sub logged {
	my ($t, $file, $line) = @_;
	my $count = () = $t->read_file($file) =~ /\[info\] \S+ \*\d+ $line$/mg;
	return $count;
}

sub request {
	my ($data, $apart, $sni) = @_;
	my $s = Test::Nginx::HTTP3->new(8980, sni => $sni || 'localhost');
	my $body = headers($s, '/body');
	$s->raw_write($s->build_stream($body, sid => 0, start => 1));

	$s->raw_write($s->build_stream($data, sid => 4, start => $apart));
	if ($apart) {
		select undef, undef, undef, 0.2;
		$s->raw_write($s->build_stream('', sid => 4,
			offset => length($data)));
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
	my ($s, $path) = @_;
	my $block = "\x00\x00";
	$block .= Test::Nginx::HTTP3::qpack($s, @$_) foreach
		[':method', 'POST'], [':scheme', 'https'], [':path', $path],
		[':authority', 'localhost'];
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
