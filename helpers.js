import WebSocket from "ws";
import jwt from "jsonwebtoken";

const BASE_URL = "http://localhost:3000";
const WS_URL = "ws://localhost:3000/ws";
const JWT_SECRET = process.env.JWT_SECRET || "your-secret-key";

async function httpRequest(method, path, body = null, token = null) {
  const headers = {
    "Content-Type": "application/json",
  };

  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  const options = {
    method,
    headers,
  };

  if (body && (method === "POST" || method === "PUT" || method === "PATCH")) {
    options.body = JSON.stringify(body);
  }

  const response = await fetch(`${BASE_URL}${path}`, options);
  const data = await response.json();

  return {
    status: response.status,
    data,
  };
}

async function post(path, body, token = null) {
  return httpRequest("POST", path, body, token);
}

async function get(path, token = null) {
  return httpRequest("GET", path, null, token);
}

function generateEmail(prefix = "test") {
  return `${prefix}_${Date.now()}_${Math.random().toString(36).substring(7)}@test.com`;
}

async function createUser(role, supervisorId = null, name = null) {
  const email = generateEmail(role);
  const body = {
    name: name || `Test ${role}`,
    email,
    password: "password123",
    role,
  };

  if (role === "agent" && supervisorId) {
    body.supervisorId = supervisorId;
  }

  const response = await post("/auth/signup", body);
  if (!response.data.success) {
    throw new Error(`Failed to create ${role}: ${response.data.error}`);
  }

  const loginResponse = await post("/auth/login", { email, password: "password123" });
  if (!loginResponse.data.success) {
    throw new Error(`Failed to login as ${role}: ${loginResponse.data.error}`);
  }

  return {
    ...response.data.data,
    token: loginResponse.data.data.token,
    email,
    password: "password123",
  };
}

function generateTestToken(userId, role) {
  return jwt.sign({ userId, role }, JWT_SECRET, { expiresIn: "1h" });
}

function createWebSocket(token) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`${WS_URL}?token=${token}`);
    const timeout = setTimeout(() => {
      reject(new Error("WebSocket connection timeout"));
    }, 5000);

    ws.on("open", () => {
      clearTimeout(timeout);
      resolve(ws);
    });

    ws.on("error", (error) => {
      clearTimeout(timeout);
      reject(error);
    });
  });
}

async function createMultipleWebSockets(tokens) {
  return Promise.all(tokens.map((token) => createWebSocket(token)));
}

function sendWsMessage(ws, event, data) {
  ws.send(JSON.stringify({ event, data }));
}

function waitForWsMessage(ws, eventType = null, timeout = 5000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`Timeout waiting for WebSocket message${eventType ? ` (${eventType})` : ""}`));
    }, timeout);

    const handler = (rawData) => {
      try {
        const message = JSON.parse(rawData.toString());
        if (!eventType || message.event === eventType) {
          clearTimeout(timer);
          ws.off("message", handler);
          resolve(message);
        }
      } catch (error) {
      }
    };

    ws.on("message", handler);
  });
}

function closeWebSocket(ws) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.close();
  }
}

function closeMultipleWebSockets(sockets) {
  sockets.forEach(closeWebSocket);
}

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function collectMessages(ws, duration = 200) {
  return new Promise((resolve) => {
    const messages = [];
    const handler = (rawData) => {
      try {
        messages.push(JSON.parse(rawData.toString()));
      } catch (e) {
      }
    };

    ws.on("message", handler);

    setTimeout(() => {
      ws.off("message", handler);
      resolve(messages);
    }, duration);
  });
}

export {
  BASE_URL,
  WS_URL,
  JWT_SECRET,
  httpRequest,
  post,
  get,
  generateEmail,
  createUser,
  generateTestToken,
  createWebSocket,
  createMultipleWebSockets,
  sendWsMessage,
  waitForWsMessage,
  closeWebSocket,
  closeMultipleWebSockets,
  wait,
  collectMessages,
};

