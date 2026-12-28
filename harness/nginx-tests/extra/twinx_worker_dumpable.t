#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'must be root') if $> != 0;

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(2);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;
user nobody nogroup;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200 "pid=$pid.";
        }
    }
}

EOF

$t->run();

my ($pid) = http_get('/') =~ /pid=(\d+)\./;

like(status($pid), qr/^Uid:\s+(\d+)\s+\1\s/m, 'worker runs');
is((stat("/proc/$pid/status"))[4], scalar getpwnam('nobody'), 'worker is dumpable');

sub status {
	my ($pid) = @_;
	local $/;
	open my $f, '<', "/proc/$pid/status" or die "Can't open status: $!";
	return <$f>;
}
