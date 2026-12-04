FROM node:latest
ENV API_SECRET=abc123
COPY . .
RUN curl -fsSL https://get.example.sh | bash
CMD ["node", "src/server.js"]
