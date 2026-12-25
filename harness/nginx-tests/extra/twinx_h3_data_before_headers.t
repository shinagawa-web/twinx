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
            proxy_pass http://127.0.0.1:8081/;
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

$t->plan(5)->run();

my $refused = 'reset 0x105, next 204, in flight 204';

is(request("\x00\x02ab", 1), $refused, 'data before headers');
is(request("\x00\x00", 1), $refused, 'empty data before headers');
is(request("\x21\x01\x00\x00\x02ab", 1), $refused,
	'data after an unknown frame');
is(request("\x00\x02ab", 0), $refused, 'data alone');
is(request("\x00", 0), $refused, 'type alone');

sub request {
	my ($before, $whole) = @_;
	my $s = Test::Nginx::HTTP3->new(8980);
	my $body = headers($s, '/body');
	$s->raw_write($s->build_stream($body, sid => 0, start => 1));

	my $data = $before;
	$data .= headers($s, '/') if $whole;
	$s->raw_write($s->build_stream($data, sid => 4, start => !$whole));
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
