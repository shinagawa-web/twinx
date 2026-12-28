#!/usr/bin/perl

use warnings;
use strict;
no warnings qw/portable/;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no /proc') unless -r "/proc/$$/maps";

my $t = Test::Nginx->new()
	->has(qw/http http_ssl proxy cache limit_req limit_conn upstream_zone/)
	->plan(11);

$t->write_file('index.html', '');

configure($t, 'start', zones('2m', '$uri'));
$t->run();

my $pid = $t->read_file('nginx.pid') =~ /(\d+)/ ? $1 : 0;

ok(reload($t, $pid, 'first', zones('3m', '$uri')), 'first reload');
retired($t);
my $first = mapped($pid);
cmp_ok($first, '>', 10 * 2 ** 20, 'zones are mapped')
	or warn "mapped $first\n";

for my $size (qw/4m 5m 6m/) {
	reload($t, $pid, $size, zones($size, '$uri'));
	reload($t, $pid, "after $size", zones('3m', '$uri'));
	same($pid, $first, "mappings after $size");
}

like(http_get('/'), qr/ 200 /, 'limit first');

configure($t, 'refused', zones('7m', '$args'));
kill 'HUP', $pid;
for (1 .. 50) {
	last if $t->read_file('error.log') =~ /\[emerg\].*"kept"/;
	select undef, undef, undef, 0.1;
}
like($t->read_file('error.log'), qr/\[emerg\].*"kept"/, 'refused');
same($pid, $first, 'mappings after refused');

ok(reload($t, $pid, 'again', zones('3m', '$uri')), 'reload after refused');
like(http_get('/'), qr/ 503 /, 'zone in use kept');

reload($t, $pid, 'none', '');
my $none = settled($pid, 2 ** 20 - 1);
cmp_ok($none, '<', 2 ** 20, 'mappings without zones')
	or warn "mapped $none, with zones $first\n";

sub retired {
	my ($t) = @_;
	for (1 .. 100) {
		return if $t->read_file('error.log') =~ /gracefully shutting down/;
		select undef, undef, undef, 0.1;
	}
	warn "no old worker shuts down\n";
}

sub same {
	my ($pid, $first, $name) = @_;
	my $now = settled($pid, $first);
	is($now, $first, $name) or warn "$name: mapped $now, expected $first\n";
}

sub mapped {
	my ($pid) = @_;
	my $sum = 0;
	open my $f, '<', "/proc/$pid/maps" or return -1;
	while (<$f>) {
		$sum += hex($2) - hex($1) if /^(\w+)-(\w+) rw-s /;
	}
	return $sum;
}

sub settled {
	my ($pid, $most) = @_;
	my $now;
	for (1 .. 100) {
		$now = mapped($pid);
		last if $now <= $most;
		select undef, undef, undef, 0.1;
	}
	return $now;
}

sub reload {
	my ($t, $pid, $text, $zones) = @_;
	configure($t, $text, $zones);
	kill 'HUP', $pid;
	for (1 .. 50) {
		return 1 if (http_get('/conf') || '') =~ /conf $text$/;
		select undef, undef, undef, 0.1;
	}
	return 0;
}

sub zones {
	my ($size, $key) = @_;
	return <<"EOF";
    proxy_cache_path %%TESTDIR%%/cache keys_zone=cache:$size;
    limit_req_zone \$uri zone=req:$size rate=1r/m;
    limit_req_zone $key zone=kept:1m rate=1r/m;
    limit_conn_zone \$uri zone=conn:$size;
    ssl_session_cache shared:ssl:$size;

    upstream u {
        zone u $size;
        server 127.0.0.1:8081;
    }
EOF
}

sub configure {
	my ($t, $text, $zones) = @_;
	my $limit = $zones ? 'limit_req zone=kept; limit_conn conn 1;' : '';

	$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

$zones
    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            $limit
        }

        location /conf {
            return 200 "conf $text";
        }
    }
}

EOF
}
