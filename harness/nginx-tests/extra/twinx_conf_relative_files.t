#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Socket::INET;
use MIME::Base64;
use POSIX ();

select STDERR; $| = 1;
select STDOUT; $| = 1;

sub launch {
	my ($d, @more) = @_;
	my $pid = fork();
	die "fork: $!" unless defined $pid;
	return $pid if $pid;
	open STDOUT, '>', "$d/out.txt";
	open STDERR, '>', "$d/err.txt";
	exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'conf/nginx.conf', '-e', 'error.log', @more) or POSIX::_exit(1);
}

sub configure {
	my ($t, $http, $rest) = @_;
	$t->write_file_expand('conf/nginx.conf', "%%TEST_GLOBALS%%\ndaemon off;\nevents { }\nhttp { %%TEST_GLOBALS_HTTP%%\n$http }\n$rest\n");
}

sub accepted {
	my ($t, $name, $http, $rest) = @_;
	configure($t, $http, $rest // '');
	my $d = $t->testdir();
	waitpid(launch($d, '-t'), 0);
	my $status = $?;
	is($status, 0, $name) or diag($t->read_file('err.txt'));
}

sub get {
	my ($uri) = @_;
	my $auth = encode_base64('user:secret', '');
	return http("GET $uri HTTP/1.0\r\nHost: localhost\r\nAuthorization: Basic $auth\r\n\r\n") // '';
}

my $t = Test::Nginx->new()
	->has(qw/http http_ssl http_v3 proxy grpc uwsgi auth_basic map rewrite mail mail_ssl imap/)
	->has(qw/stream stream_ssl stream_map stream_return/)->has_daemon('openssl');
my $d = $t->testdir();
mkdir "$d/$_" for qw{conf www conf/www};

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
[ ca ]
default_ca = myca
[ myca ]
database = $d/index.txt
default_md = sha256
default_crl_days = 30
EOF
$t->write_file('index.txt', '');
for my $command (
	"req -x509 -new -config $d/openssl.conf -subj /CN=conf/ -out $d/conf/cert.pem -keyout $d/conf/cert.key",
	"rsa -in $d/conf/cert.key -out $d/conf/locked.key -aes128 -passout pass:secret",
	"ca -gencrl -config $d/openssl.conf -cert $d/conf/cert.pem -keyfile $d/conf/cert.key -out $d/conf/crl.pem",
	"dhparam -dsaparam -out $d/conf/dh.pem 2048",
) {
	system("openssl $command >>$d/openssl.out 2>&1") == 0 or die "openssl $command: $!";
}
$t->write_file('conf/password', "secret\n");
$t->write_file('conf/ticket.key', '1' x 48);
$t->write_file('conf/host.key', '1' x 32);
$t->write_file('conf/ocsp.der', "\x30\x03\x0a\x01\x06");
$t->write_file('conf/htpasswd', "user:{PLAIN}secret\n");
$t->write_file('www/index.html', 'from prefix');
$t->write_file('conf/www/index.html', 'from conf');

my $pair = "ssl_certificate $d/conf/cert.pem; ssl_certificate_key $d/conf/cert.key;";
my %server = (
	ssl_certificate => "ssl_certificate cert.pem; ssl_certificate_key $d/conf/cert.key;",
	ssl_certificate_key => "ssl_certificate $d/conf/cert.pem; ssl_certificate_key cert.key;",
	ssl_password_file => "ssl_certificate $d/conf/cert.pem; ssl_certificate_key $d/conf/locked.key; ssl_password_file password;",
	ssl_client_certificate => "$pair ssl_verify_client on; ssl_client_certificate cert.pem;",
	ssl_trusted_certificate => "$pair ssl_trusted_certificate cert.pem;",
	ssl_crl => "$pair ssl_verify_client on; ssl_client_certificate $d/conf/cert.pem; ssl_crl crl.pem;",
	ssl_dhparam => "$pair ssl_dhparam dh.pem;",
	ssl_session_ticket_key => "$pair ssl_session_ticket_key ticket.key;",
	ssl_conf_command => "$pair ssl_conf_command Certificate cert.pem;",
	ssl_stapling_file => "$pair ssl_stapling on; ssl_stapling_file ocsp.der;",
);
my %client = (
	ssl_certificate => "P_ssl_certificate cert.pem; P_ssl_certificate_key $d/conf/cert.key;",
	ssl_certificate_key => "P_ssl_certificate $d/conf/cert.pem; P_ssl_certificate_key cert.key;",
	ssl_password_file => "P_ssl_certificate $d/conf/cert.pem; P_ssl_certificate_key $d/conf/locked.key; P_ssl_password_file password;",
	ssl_trusted_certificate => "P_ssl_verify on; P_ssl_trusted_certificate cert.pem;",
	ssl_crl => "P_ssl_verify on; P_ssl_trusted_certificate $d/conf/cert.pem; P_ssl_crl crl.pem;",
	ssl_conf_command => "P_ssl_conf_command Certificate cert.pem;",
);
my %pass = (proxy => 'proxy_pass https://127.0.0.1:8081', grpc => 'grpc_pass grpcs://127.0.0.1:8081', uwsgi => 'uwsgi_pass suwsgi://127.0.0.1:8081');

$t->plan(3 * keys(%server) - 1 + 4 * keys(%client) + 1 + 6);

for my $name (sort keys %server) {
	accepted($t, "http $name", "server { listen 127.0.0.1:8443 ssl; $server{$name} }");
	accepted($t, "stream $name", '', "stream { server { listen 127.0.0.1:8443 ssl; return ok; $server{$name} } }");
	next if $name eq 'ssl_stapling_file';
	accepted($t, "mail $name", '', "mail { auth_http 127.0.0.1:8081; server { listen 127.0.0.1:8443 ssl; protocol imap; $server{$name} } }");
}
for my $name (sort keys %client) {
	for my $module (sort keys %pass) {
		my $directives = $client{$name} =~ s/(?:^| )\KP_/${module}_/gr;
		accepted($t, "${module}_$name", "server { listen 127.0.0.1:8080; location / { $pass{$module}; $directives } }");
	}
	my $directives = $client{$name} =~ s/(?:^| )\KP_/proxy_/gr;
	accepted($t, "stream proxy_$name", '', "stream { server { listen 127.0.0.1:8080; proxy_pass 127.0.0.1:8081; proxy_ssl on; $directives } }");
}
accepted($t, 'quic_host_key', "server { listen 127.0.0.1:%%PORT_8980_UDP%% quic; $pair quic_host_key host.key; }");

configure($t, <<'EOF', <<'EOF');
	map $remote_addr $name { default cert; }
	map $remote_addr $users { default htpasswd; }
	server {
		listen 127.0.0.1:8080;
		root www;
		location /fixed/ { auth_basic x; auth_basic_user_file htpasswd; alias www/; }
		location /variable/ { auth_basic x; auth_basic_user_file $users; alias www/; }
		location /server/ { proxy_pass https://127.0.0.1:8443; }
		location /client/ {
			proxy_ssl_certificate $name.pem;
			proxy_ssl_certificate_key $name.key;
			proxy_pass https://127.0.0.1:8444;
		}
		location /stream/ { proxy_pass https://127.0.0.1:8445; }
	}
	server {
		listen 127.0.0.1:8443 ssl;
		ssl_certificate $name.pem;
		ssl_certificate_key $name.key;
		return 200 served;
	}
	server {
		listen 127.0.0.1:8444 ssl;
		ssl_certificate cert.pem;
		ssl_certificate_key cert.key;
		ssl_verify_client optional_no_ca;
		return 200 "client $ssl_client_s_dn";
	}
EOF
stream {
	map $remote_addr $name { default cert; }
	server {
		listen 127.0.0.1:8445 ssl;
		ssl_certificate $name.pem;
		ssl_certificate_key $name.key;
		proxy_ssl on;
		proxy_ssl_certificate $name.pem;
		proxy_ssl_certificate_key $name.key;
		proxy_pass 127.0.0.1:8444;
	}
}
EOF
my $pid = launch($d);
$t->waitforsocket('127.0.0.1:' . port(8080));

like(get('/'), qr/from prefix/, 'root stays in the prefix');
like(get('/fixed/'), qr/200 OK.*from prefix/s, 'auth_basic_user_file');
like(get('/variable/'), qr/200 OK.*from prefix/s, 'auth_basic_user_file with a variable');
like(get('/server/'), qr/served/, 'ssl_certificate with a variable');
like(get('/client/'), qr/client CN=conf/, 'proxy_ssl_certificate with a variable');
like(get('/stream/'), qr/client CN=conf/, 'stream certificates with variables');

kill 'TERM', $pid;
waitpid $pid, 0;
