#!/usr/bin/perl

use warnings;
use strict;

use Digest::MD5 qw/ md5_hex /;
use File::Find;
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http dav proxy cache/);

my $d = $t->testdir();
my $far = "/dev/shm/twinx_far_$$";

mkdir $far or plan(skip_all => 'no /dev/shm');
END { system('rm', '-rf', $far) if defined $far; }

plan(skip_all => 'one file system') if (stat $far)[0] == (stat $d)[0];

$t->plan(30);

$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path  $far/flat  keys_zone=flat:1m;
    proxy_cache_path  $far/levels  keys_zone=levels:1m levels=1:2;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            root $far;
            dav_methods PUT;
            dav_access user:rw group:r all:r;
        }

        location /move/ {
            alias %%TESTDIR%%/;
            dav_methods MOVE;
        }

        location /store/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_store $far/\$arg_to;
            proxy_store_access user:rw group:r all:r;
        }

        location /cache/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_cache \$arg_zone;
            proxy_cache_key \$uri;
            proxy_cache_valid 200 1h;
            proxy_cache_bypass \$arg_again;
            add_header X-Cache \$upstream_cache_status;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            root %%TESTDIR%%/up;
        }
    }
}

EOF

mkdir "$d/up";
symlink $far, "$d/far";
$t->write_file('up/f', 'NEW');

$t->run();

my $date = 'Thu, 01 Jan 2015 00:00:00 GMT';
my %do = (
	PUT => sub {
		http("PUT /$_[1] HTTP/1.0\nHost: localhost\nDate: $date\n"
			. "Content-Length: 3\n\nNEW");
	},
	MOVE => sub {
		my ($t, $to) = @_;
		$t->write_file('src', 'NEW');
		chmod 0644, $t->testdir() . '/src';
		http("MOVE /move/src HTTP/1.0\nHost: localhost\n"
			. "Destination: /move/far/$to\n\n");
	},
	proxy_store => sub { http_get("/store/f?to=$_[1]"); },
);

for my $name (qw/ PUT MOVE proxy_store /) {
	old("$far/f");
	open my $held, '<', "$far/f" or die "$far/f: $!";
	$do{$name}->($t, 'f');
	settled("$far/f");

	isnt((stat "$far/f")[1], (stat $held)[1], "$name inode");
	is(mode("$far/f"), '0644', "$name mode");
	is(content("$far/f"), 'NEW', "$name content");
	is((stat "$far/f")[9], 1420070400, 'PUT time') if $name eq 'PUT';

	old("$far/behind");
	symlink "$far/behind", "$far/link";
	$do{$name}->($t, 'link');
	settled("$far/link");

	ok(!-l "$far/link", "$name replaces a symlink");
	is(content("$far/behind"), 'old', "$name leaves the file behind it");
	is(content("$far/link"), 'NEW', "$name content over a symlink");
	unlink "$far/link";
}

my $md5 = md5_hex('/cache/big');
my %cached = (
	flat => "$far/flat/$md5",
	levels => "$far/levels/" . substr($md5, -1) . '/' . substr($md5, -3, 2)
		. "/$md5",
);

for my $zone (qw/ flat levels /) {
	my ($first, $second) = map { $_ x 100000 } qw/ a b /;
	my $file = $cached{$zone};

	$t->write_file('up/big', $first);
	http_get("/cache/big?zone=$zone");
	ends($file, $first);
	is(mode($file), '0600', "$zone cache file mode");

	$t->write_file('up/big', $second);
	ok(answer($zone) eq "HIT $first", "$zone cached");

	http_get("/cache/big?zone=$zone&again=1");
	ends($file, $second);
	$t->write_file('up/big', $first);
	ok(answer($zone) eq "HIT $second", "$zone cached over an older file");

	is(join(' ', files("$far/$zone")), $file, "$zone nothing beside");
}

is(join(' ', files("$d/proxy_temp")), '', 'nothing left in the temporary path');

unlink "$far/f";
mkdir "$far/f";
$do{proxy_store}->($t, 'f');
$t->stop();

my @left = grep { /\.\d+$/ } glob "$far/*";
is("@left", '', 'nothing left beside');
like($t->read_file('error.log'),
	qr!\[crit\] .*rename\(\) "\S+/f\.\d{10}" to "\S+/f" failed \(21: !,
	'rename error');

sub old {
	my ($path) = @_;
	open my $f, '>', $path or die "$path: $!";
	print $f 'old';
	close $f;
	chmod 0600, $path;
}

sub settled {
	my ($path) = @_;
	for (1 .. 50) {
		last if content($path) eq 'NEW';
		select undef, undef, undef, 0.02;
	}
}

sub ends {
	my ($path, $body) = @_;
	for (1 .. 100) {
		last if substr(content($path), -length $body) eq $body;
		select undef, undef, undef, 0.02;
	}
}

sub answer {
	my ($zone) = @_;
	my $r = http_get("/cache/big?zone=$zone") // '';
	my ($status) = $r =~ /^X-Cache: (\w+)/m;
	return ($status // 'none') . ' ' . ($r =~ /\x0d\x0a\x0d\x0a(.*)/s ? $1 : '');
}

sub files {
	my @found;
	find({ no_chdir => 1, wanted => sub { push @found, $_ if -f } }, @_);
	return @found;
}

sub content {
	my ($path) = @_;
	open my $f, '<', $path or return '';
	local $/;
	return scalar(<$f>) // '';
}

sub mode {
	my ($path) = @_;
	return sprintf '%04o', (stat $path)[2] & 07777;
}
