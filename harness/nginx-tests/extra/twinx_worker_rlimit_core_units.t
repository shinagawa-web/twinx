#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no /proc') unless -e "/proc/$$/limits";

my @taken = ('0', '1', '1k', '1K', '1m', '1M', '1g', '1G',
	'9223372036854775807', '8589934591g');
my @refused = ('g', '1gg', '1t', '-1', '1.5g', '1 g', '8589934592g',
	'9223372036854775808');

my $t = Test::Nginx->new()->has(qw/http rewrite/)
	->plan(@taken + @refused + 1);

is(syntax($t, $_), 'ok', "worker_rlimit_core $_") for @taken;
is(syntax($t, $_), '"worker_rlimit_core" directive invalid value',
	"worker_rlimit_core $_ refused") for @refused;

configure($t, '1g');
$t->run();

my $pid = http_get('/') =~ /\x0d\x0a\x0d\x0a(\d+)$/ ? $1 : 0;
open my $f, '<', "/proc/$pid/limits" or die "limits of $pid: $!";
like(join('', <$f>), qr/^Max core file size\s+1073741824\s+1073741824\s/m,
	'limit of the worker');
close $f;

sub configure {
	my ($t, $value) = @_;

	$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;
worker_rlimit_core "$value";

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        return 200 \$pid;
    }
}

END
}

sub syntax {
	my ($t, $value) = @_;

	configure($t, $value);

	my $d = $t->testdir();
	my $out = `$Test::Nginx::NGINX -t -p $d/ -c nginx.conf -e error.log 2>&1`;
	my $status = $?;
	unlink "$d/nginx.pid";

	return 'ok' if $status == 0;
	return $out =~ /\[emerg\] (?:\d+#\d+: )?(.*?) in \S+:\d+$/m ? $1 : $out;
}
