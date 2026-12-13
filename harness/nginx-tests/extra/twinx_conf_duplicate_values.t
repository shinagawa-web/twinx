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
	->has(qw/http proxy cache fastcgi scgi uwsgi grpc memcached gzip dav userid rewrite/)
	->has(qw/mail imap pop3 smtp/);

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

$t->write_file('error.log', '');
mkdir $t->testdir() . '/logs';
$t->write_file_expand('temp.conf', "%%TEST_GLOBALS_HTTP%%\n");

my @cases = (
	['http values given twice', <<'EOF',
events { }
http { include temp.conf;
    gzip_proxied expired no-cache expired;
    keepalive_disable msie6;
    keepalive_disable safari msie6;
    server {
        listen 127.0.0.1:8080;
        location / {
            proxy_next_upstream error timeout error;
            proxy_ignore_headers Expires;
            proxy_ignore_headers expires Vary;
            proxy_cache_methods GET get;
            proxy_cache_use_stale updating;
            proxy_cache_use_stale updating;
            fastcgi_next_upstream http_500 http_500;
            scgi_next_upstream off;
            scgi_next_upstream off;
            uwsgi_cache_use_stale error error;
            grpc_next_upstream http_502 non_idempotent http_502;
            memcached_next_upstream not_found not_found;
            dav_methods put PUT;
            userid_flags samesite=strict samesite=lax;
        }
    }
}
EOF
		['duplicate value "expired" in D/test.conf:3',
			'duplicate value "msie6" in D/test.conf:5',
			'duplicate value "error" in D/test.conf:9',
			'duplicate value "expires" in D/test.conf:11',
			'duplicate value "get" in D/test.conf:12',
			'duplicate value "updating" in D/test.conf:14',
			'duplicate value "http_500" in D/test.conf:15',
			'duplicate value "off" in D/test.conf:17',
			'duplicate value "error" in D/test.conf:18',
			'duplicate value "http_502" in D/test.conf:19',
			'duplicate value "not_found" in D/test.conf:20',
			'duplicate value "PUT" in D/test.conf:21',
			'duplicate value "samesite=lax" in D/test.conf:22', 'ok']],
	['same values in nested blocks', <<'EOF',
events { }
http { include temp.conf;
    proxy_next_upstream error;
    server {
        listen 127.0.0.1:8080;
        proxy_next_upstream error;
        location / {
            proxy_next_upstream error;
            location /a {
                proxy_next_upstream error error;
            }
        }
    }
}
EOF
		['duplicate value "error" in D/test.conf:10', 'ok']],
	['value given twice before an invalid one', <<'EOF',
events { }
http { include temp.conf;
    server {
        listen 127.0.0.1:8080;
        location / {
            dav_methods put put bad;
        }
    }
}
EOF
		['duplicate value "put" in D/test.conf:6', 'refused']],
	['mail values given twice', <<'EOF',
events { }
mail {
    imap_auth plain login;
    imap_auth PLAIN;
    pop3_auth apop apop;
    smtp_auth none cram-md5 NONE;
}
EOF
		['duplicate value "PLAIN" in D/test.conf:4',
			'duplicate value "apop" in D/test.conf:5',
			'duplicate value "NONE" in D/test.conf:6', 'ok']],
);

my @ways = $twinx ? ('-t', 'check') : ('-t');

$t->plan(@cases * @ways);

for my $case (@cases) {
	my ($name, $conf, $want) = @$case;
	for my $way (@ways) {
		is(said($t, $conf, $way), join("\n", @$want), "$way, $name");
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
		? 'ok' : $out =~ /invalid value "bad"/ ? 'refused' : "failed: $out";
	return join "\n", @said;
}

###############################################################################
