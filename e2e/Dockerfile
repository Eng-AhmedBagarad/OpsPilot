FROM node:24-alpine
RUN apk add --no-cache chromium
WORKDIR /tests
COPY package.json ./
RUN PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm install --ignore-scripts
COPY playwright.config.ts ./
COPY tests ./tests
CMD ["npm","test"]
