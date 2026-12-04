FROM node:24-slim

WORKDIR /app

# Install dependencies first so this layer is cached between code changes.
COPY package.json package-lock.json ./
RUN npm ci

COPY . .

EXPOSE 5173

# --host 0.0.0.0 makes the Vite dev server reachable from outside the container.
CMD ["npx", "vite", "--host", "0.0.0.0", "--port", "5173"]
