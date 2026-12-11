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
	->has(qw/http proxy cache fastcgi scgi uwsgi grpc memcached gzip dav userid/)
	->has(qw/mail imap pop3 smtp/);

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

$t->write_file('error.log', '');
mkdir $t->testdir() . '/logs';
$t->write_file_expand('temp.conf', "%%TEST_GLOBALS_HTTP%%\n");

my @cases = (
	['http values in capitals', <<'EOF', 'ok'],
events { }
http { include temp.conf;
    gzip_proxied Expired No-Cache AUTH;
    keepalive_disable MSIE6 Safari;
    server {
        listen 127.0.0.1:8080;
        location / {
            proxy_next_upstream Error Timeout HTTP_502 Non_Idempotent;
            fastcgi_next_upstream INVALID_HEADER Http_500 Updating;
            grpc_next_upstream Http_429 HTTP_504;
            memcached_next_upstream Not_Found Invalid_Response;
            scgi_next_upstream Error HTTP_403;
            uwsgi_next_upstream TIMEOUT HTTP_404;
            proxy_cache_use_stale Updating HTTP_500;
            fastcgi_cache_use_stale Error;
            scgi_cache_use_stale Timeout;
            uwsgi_cache_use_stale Http_503;
            proxy_cache_methods Post;
            proxy_ignore_headers x-accel-expires CACHE-CONTROL;
            dav_methods Put Delete MKCOL;
            userid_flags Secure HttpOnly SameSite=Lax;
        }
        location /off {
            proxy_next_upstream OFF;
            scgi_cache_use_stale Off;
        }
    }
}
EOF
	['updating in scgi and uwsgi', <<'EOF', 'ok'],
events { }
http { include temp.conf;
    server {
        listen 127.0.0.1:8080;
        location / {
            scgi_next_upstream error updating;
            uwsgi_next_upstream updating;
        }
    }
}
EOF
	['mail values in capitals', <<'EOF', 'ok'],
events { }
mail {
    imap_auth PLAIN Login;
    pop3_auth APOP Cram-MD5;
    smtp_auth Plain EXTERNAL;
}
EOF
	['invalid value in capitals', <<'EOF', 'invalid value "MSIE7" in D/test.conf:3'],
events { }
http { include temp.conf;
    keepalive_disable MSIE7;
}
EOF
	['updating in grpc', <<'EOF', 'invalid value "Updating" in D/test.conf:6'],
events { }
http { include temp.conf;
    server {
        listen 127.0.0.1:8080;
        location / {
            grpc_next_upstream error Updating;
        }
    }
}
EOF
	['http code in memcached', <<'EOF', 'invalid value "HTTP_404" in D/test.conf:6'],
events { }
http { include temp.conf;
    server {
        listen 127.0.0.1:8080;
        location / {
            memcached_next_upstream HTTP_404;
        }
    }
}
EOF
);

my @ways = $twinx ? ('-t', 'check') : ('-t');

$t->plan(@cases * @ways);

for my $case (@cases) {
	my ($name, $conf, $want) = @$case;
	for my $way (@ways) {
		is(said($t, $conf, $way), $want, "$way, $name");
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

	my @warned = $way eq '-t'
		? $out =~ /\[warn\] (?:\d+#\d+: )?(.*)$/mg
		: $out =~ /^warning: (.*)$/mg;
	return "warned: @warned" if @warned;
	return 'ok' if $passed && ($way ne '-t' || $out =~ /test is successful/);
	return $1 if $way ne '-t' && $out =~ /^twinx: (.*)$/m;
	return $1 if $out =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m;
	return "failed: $out";
}

###############################################################################
