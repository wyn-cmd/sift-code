FROM php:7.4.33-apache-bullseye@sha256:c9d7e608f73832673479770d66aacc8100011ec751d1905ff63fae3fe2e0ca6d

COPY apache/ports.conf /etc/apache2/ports.conf
COPY apache/000-default.conf /etc/apache2/sites-available/000-default.conf
COPY apache/zz-hardening.conf /etc/apache2/conf-enabled/zz-hardening.conf
COPY php/zz-hardening.ini /usr/local/etc/php/conf.d/zz-hardening.ini
COPY html/ /var/www/html/

RUN a2dismod status autoindex \
    && rm -f /etc/apache2/conf-enabled/other-vhosts-access-log.conf \
    && mkdir -p /var/www/html/uploads /var/run/apache2 /var/lock/apache2 /var/log/apache2 \
    && chown -R www-data:www-data /var/www/html/uploads /var/run/apache2 /var/lock/apache2 /var/log/apache2 \
    && chmod 0750 /var/www/html/uploads \
    && touch /etc/flag.txt && chmod 0644 /etc/flag.txt

USER www-data
EXPOSE 8080
CMD ["apache2-foreground"]
