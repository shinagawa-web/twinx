#!/usr/bin/perl

use warnings;
use strict;

use Test::More;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my %pass = (
	proxy => 'proxy_pass http://127.0.0.1:8081;',
	fastcgi => 'fastcgi_pass 127.0.0.1:8081;',
	memcached => 'memcached_pass 127.0.0.1:8081;',
	grpc => 'grpc_pass 127.0.0.1:8081;',
	uwsgi => 'uwsgi_pass 127.0.0.1:8081;',
	scgi => 'scgi_pass 127.0.0.1:8081;',
);

my $t = Test::Nginx->new()
	->has(qw/http proxy fastcgi uwsgi scgi grpc memcached rewrite/);

my ($locations, @cases) = ('');

for my $outer (sort keys %pass) {
	for my $inner (sort keys %pass) {
		next if $outer eq $inner;
		my $name = "${outer}_$inner";
		$locations .= <<"END";
        location /if_$name {
            $pass{$outer}
            if (\$arg_f) {
                $pass{$inner}
            }
        }
        location /two_$name {
            $pass{$outer}
            $pass{$inner}
        }
END
		push @cases, ["/if_$name", $outer], ["/if_$name?f=1", $inner],
			["/two_$name", $inner];
	}
}

$locations .= <<"END";
        location /except {
            fastcgi_pass 127.0.0.1:8081;
            limit_except POST {
                $pass{proxy}
            }
        }
        location /later {
            fastcgi_pass 127.0.0.1:8081;
            if (\$arg_f) {
                $pass{proxy}
            }
            if (\$arg_m) {
                $pass{memcached}
            }
        }
END
push @cases, ['/except', 'proxy'], ['/later?f=1&m=1', 'memcached'];

$t->write_file_expand('nginx.conf', <<"EOC");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        set \$memcached_key k;

$locations
    }
}

EOC

my $log = $t->testdir() . '/kind.log';

$t->run_daemon(\&kind_daemon, port(8081), $log);
$t->run()->plan(scalar @cases);
$t->waitforsocket('127.0.0.1:' . port(8081));

for (@cases) {
	my ($uri, $want) = @$_;
	is(kind($log, $uri), $want, "$uri goes to $want");
}

sub kind {
	my ($log, $uri) = @_;

	unlink $log;
	http_get($uri);
	open my $h, '<', $log or return 'none';
	my $kind = <$h> // '';
	chomp $kind;
	return $kind;
}

sub kind_daemon {
	my ($port, $log) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 16,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $c = $server->accept()) {
		$c->sysread(my $b, 4096) or next;

		my $kind = $b =~ /^PRI/ ? 'grpc'
			: $b =~ /^\x01\x01/ ? 'fastcgi'
			: $b =~ /^get / ? 'memcached'
			: $b =~ /^GET / ? 'proxy'
			: $b =~ /^\d+:/ ? 'scgi'
			: $b =~ /^\0/ ? 'uwsgi' : 'unknown';

		open my $h, '>>', $log or die "Can't open $log: $!\n";
		print $h "$kind\n";
		close $h;
		close $c;
	}
}
