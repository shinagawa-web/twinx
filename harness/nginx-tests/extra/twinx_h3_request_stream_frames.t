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

my %frames = (
	'priority' => 2,
	'cancel push' => 3,
	'settings' => 4,
	'push promise' => 5,
	'ping' => 6,
	'goaway' => 7,
	'window update' => 8,
	'continuation' => 9,
	'max push id' => 13,
);

$t->plan(3 * keys(%frames) + 6)->run();

my $refused = 'reset 0x105, next 204';
my $data = "\x00\x02ab";

foreach my $name (sort { $frames{$a} <=> $frames{$b} } keys %frames) {
	my $type = chr($frames{$name});
	my $frame = "$type\x01\x00";
	is(request(1, '/', $frame, ''), $refused, "$name before headers");
	is(request(1, '/body', '', $frame . $data), $refused,
		"$name after headers");
	is(request(1, '/body', '', $data . $frame . $data), $refused,
		"$name between data");
}

is(request(1, '/', "\x04", undef), $refused, 'type alone before headers');
is(request(1, '/body', '', $data . "\x04", 1), $refused, 'type alone in body');
is(request(0, '/', "\x21\x01\x00", ''), '204, next 204',
	'unknown before headers');
is(request(0, '/body', '', "$data\x21\x01\x00$data"), '204, next 204',
	'unknown between data');
is(request(0, '/body', '', "$data\x01\x02\x00\x00\x04\x01\x00"), '204, next 204',
	'settings after trailers');
is(request(0, '/', '', "$data\x04\x01\x00"), '204, next 204',
	'settings in a body not read');

sub request {
	my ($reset, $path, $before, $after, $open) = @_;
	my $s = Test::Nginx::HTTP3->new(8980);
	my $data = $before;
	$data .= headers($s, $path) . $after if defined $after;
	$s->raw_write($s->build_stream($data, sid => 0,
		start => $open || !defined $after));

	my $frames = $s->read(all => [$reset
		? { type => 'RESET_STREAM' } : { sid => 0, fin => 1 }],
		wait => 1);
	my $first = answer($frames, 0);
	$s->{requests} = 1;
	my $sid = $s->new_stream({ path => '/' }, 4);
	$frames = $s->read(all => [{ sid => $sid, fin => 1 }], wait => 2);
	return "$first, next " . answer($frames, $sid);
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
