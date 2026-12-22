FROM php:8.3-apache

# Extensions PHP requises par Aegis Locker (PDO MySQL, ZipArchive, Sodium/OpenSSL)
RUN apt-get update && apt-get install -y --no-install-recommends \
      libzip-dev \
      unzip \
    && docker-php-ext-install pdo_mysql zip \
    && a2enmod rewrite headers \
    && rm -rf /var/lib/apt/lists/*

# Pointer Apache directement sur public/ (config/, database/, storage/ hors racine HTTP)
ENV APACHE_DOCUMENT_ROOT=/var/www/html/public
RUN sed -ri -e 's!/var/www/html!${APACHE_DOCUMENT_ROOT}!g' /etc/apache2/sites-available/*.conf \
    && sed -ri -e 's!/var/www/!${APACHE_DOCUMENT_ROOT}!g' /etc/apache2/apache2.conf /etc/apache2/conf-available/*.conf \
    && sed -ri -e 's!AllowOverride None!AllowOverride All!g' /etc/apache2/apache2.conf

WORKDIR /var/www/html
COPY . /var/www/html

RUN mkdir -p /var/www/html/storage/shares \
    && chown -R www-data:www-data /var/www/html/storage

EXPOSE 80
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD php -r "exit(@file_get_contents('http://127.0.0.1/api/health.php') === false ? 1 : 0);"
