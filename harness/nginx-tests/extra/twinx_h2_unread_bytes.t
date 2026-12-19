#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Socket qw/ SOL_SOCKET SO_SNDBUF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2/)->plan(2);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080 rcvbuf=64k;
        server_name  localhost;

        http2 on;

        location / {
            return 200 "SEE-THIS";
        }
    }
}

EOF

$t->run();

local $SIG{PIPE} = 'IGNORE';

my $s = Test::Nginx::HTTP2->new();
setsockopt($s->{socket}, SOL_SOCKET, SO_SNDBUF, 65536);
$s->read(all => [{ type => 'SETTINGS' }], wait => 1);

my @frames;
my $zeros = "\x00" x 65536;
my $sent = syswrite($s->{socket}, pack('CnCCN', 0xff, 0xffff, 0x77, 0, 0)) || 0;

for (1 .. 192) {
	my $n = syswrite($s->{socket}, $zeros);
	last unless $n;
	$sent += $n;
	if (IO::Select->new($s->{socket})->can_read(0)) {
		push @frames, @{$s->read(wait => 0.1)};
		last if grep { $_->{type} eq 'GOAWAY' } @frames;
	}
}

push @frames, @{$s->read(all => [{ type => 'GOAWAY' }], wait => 3)}
	unless grep { $_->{type} eq 'GOAWAY' } @frames;

my ($goaway) = grep { $_->{type} eq 'GOAWAY' } @frames;
is($goaway && $goaway->{code}, 0, 'unknown frame of 16M bytes goes away');
ok($sent < 12 << 20, 'connection closed before the frame ends');
