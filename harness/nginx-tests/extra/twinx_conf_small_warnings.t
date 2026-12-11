#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http upstream_hash upstream_ip_hash upstream_least_conn upstream_random/)
	->has(qw/upstream_keepalive/)
	->has(qw/stream stream_upstream_hash stream_upstream_least_conn stream_upstream_random/);

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

$t->write_file('error.log', '');
mkdir $t->testdir() . '/logs';
$t->write_file_expand('temp.conf', "%%TEST_GLOBALS_HTTP%%\n");

my $absolute = 'only the last index in "index" directive should be absolute';
my $redefined = 'load balancing method redefined';

my @cases = (
	['absolute index before the last one', <<'EOF',
events { }
http { include temp.conf;
    server {
        listen 127.0.0.1:8080;
        index /a.html b.html /c.html;
        location / {
            index a /b /c;
        }
    }
}
EOF
		["$absolute in D/test.conf:5", "$absolute in D/test.conf:7"]],
	['absolute index as the last one', <<'EOF',
events { }
http { include temp.conf;
    server {
        listen 127.0.0.1:8080;
        index a.html /index.html;
    }
}
EOF
		[]],
	['http server name with a slash', <<'EOF',
events { }
http { include temp.conf;
    server {
        listen 127.0.0.1:8080;
        server_name a.example/x ~^/b$ c.example;
    }
}
EOF
		['server name "a.example/x" has suspicious symbols in D/test.conf:5',
			'server name "~^/b$" has suspicious symbols in D/test.conf:5']],
	['http balancing methods redefined', <<'EOF',
events { }
http {
    upstream u {
        server 127.0.0.1:8081;
        ip_hash;
        least_conn;
        random;
        hash $uri;
    }
    upstream v {
        server 127.0.0.1:8081;
        sticky cookie srv_id;
        least_conn;
    }
    upstream w {
        server 127.0.0.1:8081;
        least_conn;
        keepalive 2;
    }
}
EOF
		["$redefined in D/test.conf:6", "$redefined in D/test.conf:7",
			"$redefined in D/test.conf:8", "$redefined in D/test.conf:13"]],
	['stream balancing methods redefined and server name', <<'EOF',
events { }
stream {
    upstream u {
        server 127.0.0.1:8081;
        hash $remote_addr;
        least_conn;
        random;
    }
    server {
        listen 127.0.0.1:8080;
        server_name a.example/x b.example;
        proxy_pass u;
    }
}
EOF
		["$redefined in D/test.conf:6", "$redefined in D/test.conf:7",
			'server name "a.example/x" has suspicious symbols in D/test.conf:11']],
);

my @ways = $twinx ? ('-t', 'check') : ('-t');

$t->plan(@cases * @ways);

for my $case (@cases) {
	my ($name, $conf, $want) = @$case;
	for my $way (@ways) {
		is(said($t, $conf, $way), join("\n", @$want, 'ok'), "$way, $name");
	}
}

sub said {
	my ($t, $conf, $way) = @_;
	my $d = $t->testdir();

	$t->write_file('test.conf', $conf);

	my $out = $way eq '-t'
		? `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -g 'pid nginx.pid;' -t 2>&1`
		: `$Test::Nginx::NGINX check $d/test.conf 2>&1`;
	my $passed = $? == 0;
	$out =~ s/\Q$d\E\/?/D\//g;

	my @said = $way eq '-t'
		? $out =~ /\[warn\] (?:\d+#\d+: )?(.*)$/mg
		: $out =~ /^warning: (.*)$/mg;
	push @said, $passed && ($way ne '-t' || $out =~ /test is successful/)
		? 'ok' : "failed: $out";
	return join "\n", @said;
}

###############################################################################
