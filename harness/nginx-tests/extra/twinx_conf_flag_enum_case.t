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
	->has(qw/http proxy fastcgi uwsgi grpc gzip gzip_static ssi userid autoindex limit_req limit_conn realip http_ssl http_v2/)
	->has(qw/mail smtp mail_ssl stream stream_ssl stream_return/);

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

$t->write_file('error.log', '');
mkdir $t->testdir() . '/logs';
$t->write_file_expand('temp.conf', "%%TEST_GLOBALS_HTTP%%\n");

my @cases = (
	['http values in capitals', <<'EOF', 'ok'],
events { }
http { include temp.conf;
    sendfile ON;
    tcp_nopush On;
    server_tokens Build;
    gzip On;
    gzip_vary ON;
    gzip_static Always;
    satisfy Any;
    limit_req_log_level Notice;
    limit_conn_log_level WARN;
    limit_req_dry_run On;
    lingering_close Always;
    if_modified_since Before;
    client_body_in_file_only Clean;
    add_header_inherit Merge;
    add_trailer_inherit OFF;
    ignore_invalid_headers Off;
    merge_slashes OFF;
    server {
        listen 127.0.0.1:8080;
        http2 On;
        ssl_verify_client Optional_No_CA;
        ssl_ocsp OFF;
        absolute_redirect Off;
        port_in_redirect OFF;
        location / {
            proxy_buffering OFF;
            proxy_ssl_server_name On;
            proxy_ssl_session_reuse OFF;
            proxy_ssl_verify Off;
            fastcgi_buffering Off;
            uwsgi_ssl_server_name On;
            grpc_ssl_session_reuse OFF;
            real_ip_recursive On;
            autoindex On;
            autoindex_format JSON;
            userid V1;
            ssi On;
            etag OFF;
            log_not_found Off;
            chunked_transfer_encoding Off;
            msie_padding Off;
        }
    }
}
EOF
	['stream values in capitals', <<'EOF', 'ok'],
events { }
stream {
    tcp_nodelay OFF;
    proxy_ssl_server_name On;
    proxy_ssl_session_reuse OFF;
    proxy_socket_keepalive ON;
    proxy_half_close On;
    ssl_verify_client Optional_No_CA;
    ssl_ocsp OFF;
    server {
        listen 127.0.0.1:8081;
        return ok;
    }
}
EOF
	['mail values in capitals', <<'EOF', 'ok'],
events { }
mail {
    starttls OFF;
    ssl_verify_client Optional_No_CA;
    proxy_pass_error_message On;
    xclient Off;
}
EOF
	['main and events values in capitals', <<'EOF', 'ok'],
daemon OFF;
master_process On;
events {
    multi_accept On;
    accept_mutex Off;
}
EOF
	['invalid flag value in capitals', <<'EOF', 'invalid value "Yes" in "sendfile" directive, it must be "on" or "off" in D/test.conf:3'],
events { }
http { include temp.conf;
    sendfile Yes;
}
EOF
	['invalid enum value in capitals', <<'EOF', 'invalid value "Some" in D/test.conf:3'],
events { }
http { include temp.conf;
    satisfy Some;
}
EOF
	['invalid userid value in capitals', <<'EOF', 'invalid value "V2" in D/test.conf:3'],
events { }
http { include temp.conf;
    userid V2;
}
EOF
	['invalid server_tokens value', <<'EOF', 'invalid value "Built" in D/test.conf:3'],
events { }
http { include temp.conf;
    server_tokens Built;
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
