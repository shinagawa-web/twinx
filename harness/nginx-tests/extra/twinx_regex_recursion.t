#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/);

# (?R) matches the whole pattern again, or is refused at the start

my @cases = (
	['a|b(?R)c', 'bac', 'hit bac'],
	['/A(?:(?R)|x)b', '/Axb', 'hit /Axb'],
	['/A(?:(?R)|x)b', '/Ab', 'miss'],
	['/A(?:(?R)|x)b', '/A/Axbb', 'hit /A/Axbb'],
	['\((?:[^()]|(?R))*\)', '(a(b)c)', 'hit (a(b)c)'],
	['\p{L}(?:(?R)|y)z', 'aayzz', 'hit aayzz'],
);

$t->plan(scalar @cases);

my @refused = map { refused($t, $_->[0]) } @cases;
my @left = grep { !$refused[$_] } 0 .. $#cases;

conf($t, map { [$_, $cases[$_][0]] } @left);
$t->run();

for (0 .. $#cases) {
	my ($re, $subject, $want) = @{$cases[$_]};
	my $got = $refused[$_] ? $want : http_get("/$_?e=$subject");
	like($got, qr/(?:^|\x0d\x0a)\Q$want\E$/, "$re on $subject");
}

sub conf {
	my ($t, @places) = @_;

	my $locations = join '', map {
		my ($n, $re) = @$_;
		$re =~ s/\\/\\\\/g;
		"location = /$n { if (\$arg_e ~ \"($re)\")"
			. " { return 200 \"hit \$1\"; } return 200 miss; }\n";
	} @places;

	$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        $locations
    }
}

EOF
}

sub refused {
	my ($t, $re) = @_;
	my $d = $t->testdir();

	conf($t, [0, $re]);
	my $said = `$Test::Nginx::NGINX -p $d/ -c nginx.conf -e test.log -t 2>&1`;
	unlink "$d/nginx.pid";
	return $said =~ /\[emerg\].* is not supported by twinx in "/ ? 1 : 0;
}
