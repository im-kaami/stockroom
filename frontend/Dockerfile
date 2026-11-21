FROM nginx:1.28-alpine
ENV API_UPSTREAM=http://backend:8000 \
    PUBLIC_SCHEME=http \
    NGINX_ENTRYPOINT_LOCAL_RESOLVERS=1 \
    NGINX_ENVSUBST_FILTER=^(API_UPSTREAM|PUBLIC_SCHEME|NGINX_LOCAL_RESOLVERS)$
COPY nginx.conf /etc/nginx/templates/default.conf.template
COPY index.html app.js styles.css /usr/share/nginx/html/
