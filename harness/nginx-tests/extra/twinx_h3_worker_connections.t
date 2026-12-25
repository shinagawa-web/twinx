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

my $t = Test::Nginx->new()->has(qw/http http_v3 cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
    worker_connections 40;
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        location / {
            return 200 ok;
        }

        location /slow {
            limit_rate 1000;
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

$t->write_file('slow', 'x' x 100000);
$t->todo_alerts();
$t->plan(7)->run();

my @idle = map { [ asked('/') ] } 1 .. 45;
is(scalar(grep { $_->[1] } @idle), 45,
	'idle connections give their places back');
@idle = ();
select undef, undef, undef, 0.5;

my (@held, $refused);
for (1 .. 45) {
	my ($s, $status) = asked('/slow');
	$refused = !$status;
	last if $refused;
	push @held, $s;
}

cmp_ok(scalar(@held), '>', 2, 'connections answered');
ok($refused, 'connection without a place not answered');
is((asked('/'))[1], undef, 'next connection not answered');

@held = ();
select undef, undef, undef, 0.5;

is((asked('/'))[1], 200, 'new connection answered after the others');

$t->stop();

my $log = $t->read_file('error.log');
like($log, qr/\[alert\] .*\b40 worker_connections are not enough/, 'log');
like($log, qr/\[warn\] .*\b40 worker_connections are not enough, reusing/,
	'log - reused');

sub asked {
	my ($path) = @_;
	my $s = Test::Nginx::HTTP3->new() or return (undef, undef);
	my $sid = $s->new_stream({ path => $path });
	my $frames = $s->read(wait => 1,
		all => [{ sid => $sid, type => 'HEADERS' }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return ($s, $headers && $headers->{headers}{':status'});
}
