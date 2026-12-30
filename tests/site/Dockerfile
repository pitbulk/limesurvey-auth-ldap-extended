# LimeSurvey with an OpenLDAP server in the same container. The build context is the folder of LimeSurvey
ARG PHP=8.3
FROM php:${PHP}-cli
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libpng-dev libzip-dev libldap-dev slapd ldap-utils openssl \
 && docker-php-ext-install -j4 pdo_mysql gd zip ldap \
 && rm -rf /var/lib/apt/lists/*
RUN printf 'memory_limit=512M\nsendmail_path=/bin/true\nlog_errors=On\ndisplay_errors=On\nerror_log=/tmp/php_errors.log\nzend_extension=opcache\nopcache.enable_cli=1\nopcache.revalidate_freq=0\n' > /usr/local/etc/php/conf.d/tests.ini
COPY . /srv/limesurvey
