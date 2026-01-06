import { describe, it, expect } from "vitest";
import {
  post,
  get,
  generateEmail,
  createUser,
  createWebSocket,
  createMultipleWebSockets,
  sendWsMessage,
  waitForWsMessage,
  closeWebSocket,
  closeMultipleWebSockets,
  wait,
  collectMessages,
} from "./helpers.js";

// ============================================
// AUTH ROUTES TESTS
// ============================================

describe("Auth Routes", () => {
  describe("POST /auth/signup", () => {
    it("should signup a candidate successfully", async () => {
      const email = generateEmail("candidate");
      const response = await post("/auth/signup", {
        name: "Test Candidate",
        email,
        password: "password123",
        role: "candidate",
      });

      expect(response.status).toBe(201);
      expect(response.data.success).toBe(true);
      expect(response.data.data).toHaveProperty("_id");
      expect(response.data.data.name).toBe("Test Candidate");
      expect(response.data.data.email).toBe(email);
      expect(response.data.data.role).toBe("candidate");
      expect(response.data.data).not.toHaveProperty("password");
    });

    it("should signup an admin successfully", async () => {
      const email = generateEmail("admin");
      const response = await post("/auth/signup", {
        name: "Test Admin",
        email,
        password: "password123",
        role: "admin",
      });

      expect(response.status).toBe(201);
      expect(response.data.success).toBe(true);
      expect(response.data.data.role).toBe("admin");
    });

    it("should signup a supervisor successfully", async () => {
      const email = generateEmail("supervisor");
      const response = await post("/auth/signup", {
        name: "Test Supervisor",
        email,
        password: "password123",
        role: "supervisor",
      });

      expect(response.status).toBe(201);
      expect(response.data.success).toBe(true);
      expect(response.data.data.role).toBe("supervisor");
    });

    it("should signup an agent with valid supervisorId", async () => {
      const supervisor = await createUser("supervisor");
      const email = generateEmail("agent");

      const response = await post("/auth/signup", {
        name: "Test Agent",
        email,
        password: "password123",
        role: "agent",
        supervisorId: supervisor._id,
      });

      expect(response.status).toBe(201);
      expect(response.data.success).toBe(true);
      expect(response.data.data.role).toBe("agent");
    });

    it("should return 400 when agent signup without supervisorId", async () => {
      const email = generateEmail("agent");
      const response = await post("/auth/signup", {
        name: "Test Agent",
        email,
        password: "password123",
        role: "agent",
      });

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Invalid request schema");
    });

    it("should return 404 when agent signup with non-existent supervisorId", async () => {
      const email = generateEmail("agent");
      const fakeId = "507f1f77bcf86cd799439011";
      const response = await post("/auth/signup", {
        name: "Test Agent",
        email,
        password: "password123",
        role: "agent",
        supervisorId: fakeId,
      });

      expect(response.status).toBe(404);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Supervisor not found");
    });

    it("should return 400 when agent signup with invalid supervisorId format", async () => {
      const email = generateEmail("agent");
      const response = await post("/auth/signup", {
        name: "Test Agent",
        email,
        password: "password123",
        role: "agent",
        supervisorId: "invalid-id",
      });

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
    });

    it("should return 400 when supervisorId points to non-supervisor user", async () => {
      const candidate = await createUser("candidate");
      const email = generateEmail("agent");

      const response = await post("/auth/signup", {
        name: "Test Agent",
        email,
        password: "password123",
        role: "agent",
        supervisorId: candidate._id,
      });

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Invalid supervisor role");
    });

    it("should return 409 when email already exists", async () => {
      const email = generateEmail("duplicate");

      // First signup
      await post("/auth/signup", {
        name: "First User",
        email,
        password: "password123",
        role: "candidate",
      });

      // Second signup with same email
      const response = await post("/auth/signup", {
        name: "Second User",
        email,
        password: "password456",
        role: "candidate",
      });

      expect(response.status).toBe(409);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Email already exists");
    });

    it("should return 400 for missing name field", async () => {
      const response = await post("/auth/signup", {
        email: generateEmail(),
        password: "password123",
        role: "candidate",
      });

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Invalid request schema");
    });

    it("should return 400 for invalid email format", async () => {
      const response = await post("/auth/signup", {
        name: "Test User",
        email: "invalid-email",
        password: "password123",
        role: "candidate",
      });

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
    });

    it("should return 400 for missing password", async () => {
      const response = await post("/auth/signup", {
        name: "Test User",
        email: generateEmail(),
        role: "candidate",
      });

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
    });

    it("should return 400 for invalid role", async () => {
      const response = await post("/auth/signup", {
        name: "Test User",
        email: generateEmail(),
        password: "password123",
        role: "invalid_role",
      });

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
    });
  });

  describe("POST /auth/login", () => {
    it("should login successfully with valid credentials", async () => {
      const email = generateEmail("login");
      await post("/auth/signup", {
        name: "Login User",
        email,
        password: "password123",
        role: "candidate",
      });

      const response = await post("/auth/login", {
        email,
        password: "password123",
      });

      expect(response.status).toBe(200);
      expect(response.data.success).toBe(true);
      expect(response.data.data).toHaveProperty("token");
      expect(typeof response.data.data.token).toBe("string");
    });

    it("should return 401 for non-existent email", async () => {
      const response = await post("/auth/login", {
        email: "nonexistent@test.com",
        password: "password123",
      });

      expect(response.status).toBe(401);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Unauthorized, token missing or invalid");
    });

    it("should return 401 for incorrect password", async () => {
      const email = generateEmail("wrongpwd");
      await post("/auth/signup", {
        name: "Wrong Pwd User",
        email,
        password: "correctpassword",
        role: "candidate",
      });

      const response = await post("/auth/login", {
        email,
        password: "wrongpassword",
      });

      expect(response.status).toBe(401);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Unauthorized, token missing or invalid");
    });

    it("should return 400 for missing email", async () => {
      const response = await post("/auth/login", {
        password: "password123",
      });

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
    });

    it("should return 400 for missing password", async () => {
      const response = await post("/auth/login", {
        email: "test@test.com",
      });

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
    });

    it("should return 400 for invalid email format", async () => {
      const response = await post("/auth/login", {
        email: "invalid-email",
        password: "password123",
      });

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
    });
  });

  describe("GET /auth/me", () => {
    it("should return user info with valid token", async () => {
      const user = await createUser("candidate");

      const response = await get("/auth/me", user.token);

      expect(response.status).toBe(200);
      expect(response.data.success).toBe(true);
      expect(response.data.data._id).toBe(user._id);
      expect(response.data.data.email).toBe(user.email);
      expect(response.data.data.role).toBe("candidate");
      expect(response.data.data).not.toHaveProperty("password");
    });

    it("should return 401 without token", async () => {
      const response = await get("/auth/me");

      expect(response.status).toBe(401);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Unauthorized, token missing or invalid");
    });

    it("should return 401 with invalid token", async () => {
      const response = await get("/auth/me", "invalid-token");

      expect(response.status).toBe(401);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Unauthorized, token missing or invalid");
    });

    it("should return 401 with malformed Bearer header", async () => {
      const response = await get("/auth/me", "");

      expect(response.status).toBe(401);
      expect(response.data.success).toBe(false);
    });
  });
});

// ============================================
// CONVERSATION ROUTES TESTS
// ============================================

describe("Conversation Routes", () => {
  describe("POST /conversations", () => {
    it("should create conversation as candidate", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const response = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );

      expect(response.status).toBe(201);
      expect(response.data.success).toBe(true);
      expect(response.data.data).toHaveProperty("_id");
      expect(response.data.data.status).toBe("open");
      expect(response.data.data.supervisorId).toBe(supervisor._id);
    });

    it("should return 403 when agent tries to create conversation", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);

      const response = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        agent.token
      );

      expect(response.status).toBe(403);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Forbidden, insufficient permissions");
    });

    it("should return 403 when supervisor tries to create conversation", async () => {
      const supervisor = await createUser("supervisor");

      const response = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        supervisor.token
      );

      expect(response.status).toBe(403);
      expect(response.data.success).toBe(false);
    });

    it("should return 403 when admin tries to create conversation", async () => {
      const supervisor = await createUser("supervisor");
      const admin = await createUser("admin");

      const response = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        admin.token
      );

      expect(response.status).toBe(403);
      expect(response.data.success).toBe(false);
    });

    it("should return 409 when candidate already has active conversation", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      // Create first conversation
      await post("/conversations", { supervisorId: supervisor._id }, candidate.token);

      // Try to create second conversation
      const response = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );

      expect(response.status).toBe(409);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Candidate already has an active conversation");
    });

    it("should return 404 when supervisor not found", async () => {
      const candidate = await createUser("candidate");
      const fakeId = "507f1f77bcf86cd799439011";

      const response = await post(
        "/conversations",
        { supervisorId: fakeId },
        candidate.token
      );

      expect(response.status).toBe(404);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Supervisor not found");
    });

    it("should return 400 when supervisorId is not a valid ObjectId", async () => {
      const candidate = await createUser("candidate");

      const response = await post(
        "/conversations",
        { supervisorId: "invalid-id" },
        candidate.token
      );

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
    });

    it("should return 400 when supervisorId points to non-supervisor", async () => {
      const candidate = await createUser("candidate");
      const otherCandidate = await createUser("candidate");

      const response = await post(
        "/conversations",
        { supervisorId: otherCandidate._id },
        candidate.token
      );

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Invalid supervisor role");
    });

    it("should return 401 without token", async () => {
      const response = await post("/conversations", { supervisorId: "some-id" });

      expect(response.status).toBe(401);
      expect(response.data.success).toBe(false);
    });
  });

  describe("POST /conversations/:id/assign", () => {
    it("should assign agent to conversation", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const response = await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      expect(response.status).toBe(200);
      expect(response.data.success).toBe(true);
      expect(response.data.data.conversationId).toBe(conversationId);
      expect(response.data.data.agentId).toBe(agent._id);
      expect(response.data.data.supervisorId).toBe(supervisor._id);
    });

    it("should allow reassigning to different agent", async () => {
      const supervisor = await createUser("supervisor");
      const agent1 = await createUser("agent", supervisor._id);
      const agent2 = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      // Assign first agent
      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent1._id },
        supervisor.token
      );

      // Reassign to second agent
      const response = await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent2._id },
        supervisor.token
      );

      expect(response.status).toBe(200);
      expect(response.data.success).toBe(true);
      expect(response.data.data.agentId).toBe(agent2._id);
    });

    it("should return 403 when assigning agent that doesn't belong to supervisor", async () => {
      const supervisor1 = await createUser("supervisor");
      const supervisor2 = await createUser("supervisor");
      const agent = await createUser("agent", supervisor2._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor1._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const response = await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor1.token
      );

      expect(response.status).toBe(403);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Agent doesn't belong to you");
    });

    it("should return 403 when supervisor tries to assign to other supervisor's conversation", async () => {
      const supervisor1 = await createUser("supervisor");
      const supervisor2 = await createUser("supervisor");
      const agent = await createUser("agent", supervisor2._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor1._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const response = await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor2.token
      );

      expect(response.status).toBe(403);
      expect(response.data.success).toBe(false);
    });

    it("should return 403 when non-supervisor tries to assign", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");
      const agent = await createUser("agent", supervisor._id);

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const response = await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        candidate.token
      );

      expect(response.status).toBe(403);
      expect(response.data.success).toBe(false);
    });

    it("should return 404 when conversation not found", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const fakeId = "507f1f77bcf86cd799439011";

      const response = await post(
        `/conversations/${fakeId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      expect(response.status).toBe(404);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Conversation not found");
    });

    it("should return 404 when agent not found", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");
      const fakeAgentId = "507f1f77bcf86cd799439011";

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const response = await post(
        `/conversations/${conversationId}/assign`,
        { agentId: fakeAgentId },
        supervisor.token
      );

      expect(response.status).toBe(404);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Agent not found");
    });

    it("should return 400 when assigning non-agent user", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");
      const anotherCandidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const response = await post(
        `/conversations/${conversationId}/assign`,
        { agentId: anotherCandidate._id },
        supervisor.token
      );

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
    });

    it("should return 400 when invalid conversation ID format", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);

      const response = await post(
        `/conversations/invalid-id/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
    });

    it("should return 400 when assigning to closed conversation", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");
      const admin = await createUser("admin");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      // Close the conversation
      await post(`/conversations/${conversationId}/close`, {}, admin.token);

      // Try to assign
      const response = await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Conversation already closed");
    });
  });

  describe("GET /conversations/:id", () => {
    it("should return conversation for admin", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");
      const admin = await createUser("admin");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const response = await get(`/conversations/${conversationId}`, admin.token);

      expect(response.status).toBe(200);
      expect(response.data.success).toBe(true);
      expect(response.data.data._id).toBe(conversationId);
      expect(response.data.data.messages).toBeInstanceOf(Array);
    });

    it("should return conversation for candidate who owns it", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const response = await get(`/conversations/${conversationId}`, candidate.token);

      expect(response.status).toBe(200);
      expect(response.data.success).toBe(true);
      expect(response.data.data._id).toBe(conversationId);
    });

    it("should return conversation for assigned agent", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      // Assign agent
      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      const response = await get(`/conversations/${conversationId}`, agent.token);

      expect(response.status).toBe(200);
      expect(response.data.success).toBe(true);
    });

    it("should return conversation for supervisor who owns it", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const response = await get(`/conversations/${conversationId}`, supervisor.token);

      expect(response.status).toBe(200);
      expect(response.data.success).toBe(true);
    });

    it("should return 403 for candidate who doesn't own conversation", async () => {
      const supervisor = await createUser("supervisor");
      const candidate1 = await createUser("candidate");
      const candidate2 = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate1.token
      );
      const conversationId = convResponse.data.data._id;

      const response = await get(`/conversations/${conversationId}`, candidate2.token);

      expect(response.status).toBe(403);
      expect(response.data.success).toBe(false);
    });

    it("should return 403 for agent not assigned to conversation", async () => {
      const supervisor = await createUser("supervisor");
      const agent1 = await createUser("agent", supervisor._id);
      const agent2 = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      // Assign agent1
      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent1._id },
        supervisor.token
      );

      // agent2 tries to access
      const response = await get(`/conversations/${conversationId}`, agent2.token);

      expect(response.status).toBe(403);
      expect(response.data.success).toBe(false);
    });

    it("should return 404 for non-existent conversation", async () => {
      const admin = await createUser("admin");
      const fakeId = "507f1f77bcf86cd799439011";

      const response = await get(`/conversations/${fakeId}`, admin.token);

      expect(response.status).toBe(404);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Conversation not found");
    });

    it("should return empty messages array for new conversation", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const response = await get(`/conversations/${conversationId}`, candidate.token);

      expect(response.status).toBe(200);
      expect(response.data.data.messages).toEqual([]);
    });
  });

  describe("POST /conversations/:id/close (HTTP)", () => {
    it("should allow admin to close open conversation", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");
      const admin = await createUser("admin");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const response = await post(
        `/conversations/${conversationId}/close`,
        {},
        admin.token
      );

      expect(response.status).toBe(200);
      expect(response.data.success).toBe(true);
      expect(response.data.data.conversationId).toBe(conversationId);
      expect(response.data.data.status).toBe("closed");
    });

    it("should allow supervisor to close their own open conversation", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const response = await post(
        `/conversations/${conversationId}/close`,
        {},
        supervisor.token
      );

      expect(response.status).toBe(200);
      expect(response.data.success).toBe(true);
      expect(response.data.data.status).toBe("closed");
    });

    it("should return 403 when supervisor closes other's conversation", async () => {
      const supervisor1 = await createUser("supervisor");
      const supervisor2 = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor1._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const response = await post(
        `/conversations/${conversationId}/close`,
        {},
        supervisor2.token
      );

      expect(response.status).toBe(403);
      expect(response.data.success).toBe(false);
    });

    it("should return 403 when candidate tries to close conversation", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const response = await post(
        `/conversations/${conversationId}/close`,
        {},
        candidate.token
      );

      expect(response.status).toBe(403);
      expect(response.data.success).toBe(false);
    });

    it("should return 403 when agent tries to close via HTTP", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const response = await post(
        `/conversations/${conversationId}/close`,
        {},
        agent.token
      );

      expect(response.status).toBe(403);
      expect(response.data.success).toBe(false);
    });

    it("should return 400 when closing already closed conversation", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");
      const admin = await createUser("admin");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      // Close first time
      await post(`/conversations/${conversationId}/close`, {}, admin.token);

      // Try to close again
      const response = await post(
        `/conversations/${conversationId}/close`,
        {},
        admin.token
      );

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Conversation already closed");
    });

    it("should return 400 when closing assigned conversation via HTTP", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");
      const admin = await createUser("admin");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      // Assign agent
      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      // Agent joins to change status to "assigned"
      const agentWs = await createWebSocket(agent.token);
      sendWsMessage(agentWs, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(agentWs, "JOINED_CONVERSATION");
      closeWebSocket(agentWs);

      // Try to close via HTTP (should fail as status is "assigned", not "open")
      const response = await post(
        `/conversations/${conversationId}/close`,
        {},
        admin.token
      );

      expect(response.status).toBe(400);
      expect(response.data.success).toBe(false);
    });

    it("should return 404 for non-existent conversation", async () => {
      const admin = await createUser("admin");
      const fakeId = "507f1f77bcf86cd799439011";

      const response = await post(`/conversations/${fakeId}/close`, {}, admin.token);

      expect(response.status).toBe(404);
      expect(response.data.success).toBe(false);
      expect(response.data.error).toBe("Conversation not found");
    });
  });
});

// ============================================
// ADMIN ROUTES TESTS
// ============================================

describe("Admin Routes", () => {
  describe("GET /admin/analytics", () => {
    it("should return analytics for admin", async () => {
      const admin = await createUser("admin");

      const response = await get("/admin/analytics", admin.token);

      expect(response.status).toBe(200);
      expect(response.data.success).toBe(true);
      expect(response.data.data).toBeInstanceOf(Array);
    });

    it("should return supervisor analytics with correct structure", async () => {
      const admin = await createUser("admin");
      const supervisor = await createUser("supervisor", null, "Analytics Supervisor");
      await createUser("agent", supervisor._id);

      const response = await get("/admin/analytics", admin.token);

      expect(response.status).toBe(200);
      const supervisorAnalytics = response.data.data.find(
        (s) => s.supervisorId === supervisor._id
      );

      if (supervisorAnalytics) {
        expect(supervisorAnalytics).toHaveProperty("supervisorId");
        expect(supervisorAnalytics).toHaveProperty("supervisorName");
        expect(supervisorAnalytics).toHaveProperty("agents");
        expect(supervisorAnalytics).toHaveProperty("conversationsHandled");
        expect(typeof supervisorAnalytics.agents).toBe("number");
        expect(typeof supervisorAnalytics.conversationsHandled).toBe("number");
      }
    });

    it("should return 403 for supervisor", async () => {
      const supervisor = await createUser("supervisor");

      const response = await get("/admin/analytics", supervisor.token);

      expect(response.status).toBe(403);
      expect(response.data.success).toBe(false);
    });

    it("should return 403 for agent", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);

      const response = await get("/admin/analytics", agent.token);

      expect(response.status).toBe(403);
      expect(response.data.success).toBe(false);
    });

    it("should return 403 for candidate", async () => {
      const candidate = await createUser("candidate");

      const response = await get("/admin/analytics", candidate.token);

      expect(response.status).toBe(403);
      expect(response.data.success).toBe(false);
    });

    it("should return 401 without token", async () => {
      const response = await get("/admin/analytics");

      expect(response.status).toBe(401);
      expect(response.data.success).toBe(false);
    });

    it("should count conversationsHandled correctly for closed conversations", async () => {
      const admin = await createUser("admin");
      const supervisor = await createUser("supervisor", null, "Count Test Supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      // Create and close a conversation
      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      // Agent joins and closes
      const [candidateWs, agentWs] = await createMultipleWebSockets([
        candidate.token,
        agent.token,
      ]);

      sendWsMessage(candidateWs, "JOIN_CONVERSATION", { conversationId });
      sendWsMessage(agentWs, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(candidateWs, "JOINED_CONVERSATION");
      await waitForWsMessage(agentWs, "JOINED_CONVERSATION");

      sendWsMessage(agentWs, "CLOSE_CONVERSATION", { conversationId });
      await waitForWsMessage(candidateWs, "CONVERSATION_CLOSED");

      closeMultipleWebSockets([candidateWs, agentWs]);

      // Check analytics
      const response = await get("/admin/analytics", admin.token);
      expect(response.status).toBe(200);

      const supervisorData = response.data.data.find(
        (s) => s.supervisorId === supervisor._id
      );
      expect(supervisorData).toBeDefined();
      expect(supervisorData.agents).toBeGreaterThanOrEqual(1);
      expect(supervisorData.conversationsHandled).toBeGreaterThanOrEqual(1);
    });
  });
});

// ============================================
// WEBSOCKET TESTS
// ============================================

describe("WebSocket", () => {
  describe("Connection", () => {
    it("should connect with valid token", async () => {
      const candidate = await createUser("candidate");
      const ws = await createWebSocket(candidate.token);

      expect(ws.readyState).toBe(1);
      closeWebSocket(ws);
    });

    it("should receive ERROR and close with invalid token", async () => {
      const ws = await createWebSocket("invalid-token");

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Unauthorized or invalid token");

      // Wait for close
      await wait(100);
      expect(ws.readyState).toBe(3); // CLOSED
    });

    it("should connect multiple clients using Promise.all", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const [ws1, ws2, ws3] = await createMultipleWebSockets([
        candidate.token,
        agent.token,
        supervisor.token,
      ]);

      expect(ws1.readyState).toBe(1);
      expect(ws2.readyState).toBe(1);
      expect(ws3.readyState).toBe(1);

      closeMultipleWebSockets([ws1, ws2, ws3]);
    });
  });

  describe("JOIN_CONVERSATION", () => {
    it("should allow candidate to join their conversation", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const ws = await createWebSocket(candidate.token);
      sendWsMessage(ws, "JOIN_CONVERSATION", { conversationId });

      const message = await waitForWsMessage(ws, "JOINED_CONVERSATION");
      expect(message.event).toBe("JOINED_CONVERSATION");
      expect(message.data.conversationId).toBe(conversationId);
      expect(message.data.status).toBe("open");

      closeWebSocket(ws);
    });

    it("should allow agent to join assigned conversation and update status", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      // Assign agent
      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      const ws = await createWebSocket(agent.token);
      sendWsMessage(ws, "JOIN_CONVERSATION", { conversationId });

      const message = await waitForWsMessage(ws, "JOINED_CONVERSATION");
      expect(message.event).toBe("JOINED_CONVERSATION");
      expect(message.data.conversationId).toBe(conversationId);
      expect(message.data.status).toBe("assigned");

      closeWebSocket(ws);
    });

    it("should return ERROR when agent not assigned to conversation", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      // Don't assign agent
      const ws = await createWebSocket(agent.token);
      sendWsMessage(ws, "JOIN_CONVERSATION", { conversationId });

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Not allowed to access this conversation");

      closeWebSocket(ws);
    });

    it("should return ERROR when candidate tries to join other's conversation", async () => {
      const supervisor = await createUser("supervisor");
      const candidate1 = await createUser("candidate");
      const candidate2 = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate1.token
      );
      const conversationId = convResponse.data.data._id;

      const ws = await createWebSocket(candidate2.token);
      sendWsMessage(ws, "JOIN_CONVERSATION", { conversationId });

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Not allowed to access this conversation");

      closeWebSocket(ws);
    });

    it("should return ERROR for supervisor trying to join", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const ws = await createWebSocket(supervisor.token);
      sendWsMessage(ws, "JOIN_CONVERSATION", { conversationId });

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Forbidden for this role");

      closeWebSocket(ws);
    });

    it("should return ERROR for admin trying to join", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");
      const admin = await createUser("admin");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const ws = await createWebSocket(admin.token);
      sendWsMessage(ws, "JOIN_CONVERSATION", { conversationId });

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Forbidden for this role");

      closeWebSocket(ws);
    });

    it("should return ERROR when joining closed conversation", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");
      const admin = await createUser("admin");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      // Close the conversation
      await post(`/conversations/${conversationId}/close`, {}, admin.token);

      const ws = await createWebSocket(candidate.token);
      sendWsMessage(ws, "JOIN_CONVERSATION", { conversationId });

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Conversation already closed");

      closeWebSocket(ws);
    });

    it("should return ERROR for non-existent conversation", async () => {
      const candidate = await createUser("candidate");
      const fakeId = "507f1f77bcf86cd799439011";

      const ws = await createWebSocket(candidate.token);
      sendWsMessage(ws, "JOIN_CONVERSATION", { conversationId: fakeId });

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Not allowed to access this conversation");

      closeWebSocket(ws);
    });

    it("should allow candidate to join conversation with assigned status", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      // Agent joins first (changes status to assigned)
      const agentWs = await createWebSocket(agent.token);
      sendWsMessage(agentWs, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(agentWs, "JOINED_CONVERSATION");
      closeWebSocket(agentWs);

      // Candidate joins after (status is already assigned)
      const candidateWs = await createWebSocket(candidate.token);
      sendWsMessage(candidateWs, "JOIN_CONVERSATION", { conversationId });
      const message = await waitForWsMessage(candidateWs, "JOINED_CONVERSATION");

      expect(message.event).toBe("JOINED_CONVERSATION");
      expect(message.data.conversationId).toBe(conversationId);
      expect(message.data.status).toBe("assigned");

      closeWebSocket(candidateWs);
    });

    it("should return JOINED_CONVERSATION with correct structure", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const ws = await createWebSocket(candidate.token);
      sendWsMessage(ws, "JOIN_CONVERSATION", { conversationId });

      const message = await waitForWsMessage(ws, "JOINED_CONVERSATION");

      // Verify structure matches spec
      expect(message.event).toBe("JOINED_CONVERSATION");
      expect(message.data).toHaveProperty("conversationId");
      expect(message.data).toHaveProperty("status");
      expect(message.data.conversationId).toBe(conversationId);
      expect(["open", "assigned", "closed"]).toContain(message.data.status);

      closeWebSocket(ws);
    });
  });

  describe("SEND_MESSAGE", () => {
    it("should send message and broadcast to other participants", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      // Assign agent
      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      // Connect both using Promise.all
      const [candidateWs, agentWs] = await createMultipleWebSockets([
        candidate.token,
        agent.token,
      ]);

      // Both join
      sendWsMessage(candidateWs, "JOIN_CONVERSATION", { conversationId });
      sendWsMessage(agentWs, "JOIN_CONVERSATION", { conversationId });

      await waitForWsMessage(candidateWs, "JOINED_CONVERSATION");
      await waitForWsMessage(agentWs, "JOINED_CONVERSATION");

      // Candidate sends message
      sendWsMessage(candidateWs, "SEND_MESSAGE", {
        conversationId,
        content: "Hello, I need help!",
      });

      // Agent should receive NEW_MESSAGE
      const message = await waitForWsMessage(agentWs, "NEW_MESSAGE");
      expect(message.event).toBe("NEW_MESSAGE");
      expect(message.data.conversationId).toBe(conversationId);
      expect(message.data.content).toBe("Hello, I need help!");
      expect(message.data.senderRole).toBe("candidate");

      closeMultipleWebSockets([candidateWs, agentWs]);
    });

    it("should not receive own message", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const ws = await createWebSocket(candidate.token);
      sendWsMessage(ws, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(ws, "JOINED_CONVERSATION");

      // Send message
      sendWsMessage(ws, "SEND_MESSAGE", {
        conversationId,
        content: "My own message",
      });

      // Collect messages for short duration
      const messages = await collectMessages(ws, 300);

      // Should not have NEW_MESSAGE for own message
      const newMessages = messages.filter((m) => m.event === "NEW_MESSAGE");
      expect(newMessages.length).toBe(0);

      closeWebSocket(ws);
    });

    it("should return ERROR when not joined", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const ws = await createWebSocket(candidate.token);
      // Don't join, just try to send message
      sendWsMessage(ws, "SEND_MESSAGE", {
        conversationId,
        content: "Hello!",
      });

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("You must join the conversation first");

      closeWebSocket(ws);
    });

    it("should store messages in memory for active conversation", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      const [candidateWs, agentWs] = await createMultipleWebSockets([
        candidate.token,
        agent.token,
      ]);

      // Join
      sendWsMessage(candidateWs, "JOIN_CONVERSATION", { conversationId });
      sendWsMessage(agentWs, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(candidateWs, "JOINED_CONVERSATION");
      await waitForWsMessage(agentWs, "JOINED_CONVERSATION");

      // Send messages
      sendWsMessage(candidateWs, "SEND_MESSAGE", {
        conversationId,
        content: "Message 1",
      });
      await waitForWsMessage(agentWs, "NEW_MESSAGE");

      sendWsMessage(agentWs, "SEND_MESSAGE", {
        conversationId,
        content: "Message 2",
      });
      await waitForWsMessage(candidateWs, "NEW_MESSAGE");

      closeMultipleWebSockets([candidateWs, agentWs]);

      // Check via HTTP that messages exist in-memory
      const response = await get(`/conversations/${conversationId}`, candidate.token);
      expect(response.data.data.messages.length).toBe(2);
    });

    it("should return ERROR for supervisor trying to send message", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const ws = await createWebSocket(supervisor.token);
      sendWsMessage(ws, "SEND_MESSAGE", {
        conversationId,
        content: "Hello",
      });

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Forbidden for this role");

      closeWebSocket(ws);
    });

    it("should return ERROR for admin trying to send message", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");
      const admin = await createUser("admin");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const ws = await createWebSocket(admin.token);
      sendWsMessage(ws, "SEND_MESSAGE", {
        conversationId,
        content: "Hello",
      });

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Forbidden for this role");

      closeWebSocket(ws);
    });
  });

  describe("LEAVE_CONVERSATION", () => {
    it("should allow participant to leave conversation", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const ws = await createWebSocket(candidate.token);
      sendWsMessage(ws, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(ws, "JOINED_CONVERSATION");

      sendWsMessage(ws, "LEAVE_CONVERSATION", { conversationId });
      const message = await waitForWsMessage(ws, "LEFT_CONVERSATION");

      expect(message.event).toBe("LEFT_CONVERSATION");
      expect(message.data.conversationId).toBe(conversationId);

      closeWebSocket(ws);
    });

    it("should not receive messages after leaving", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      const [candidateWs, agentWs] = await createMultipleWebSockets([
        candidate.token,
        agent.token,
      ]);

      // Both join
      sendWsMessage(candidateWs, "JOIN_CONVERSATION", { conversationId });
      sendWsMessage(agentWs, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(candidateWs, "JOINED_CONVERSATION");
      await waitForWsMessage(agentWs, "JOINED_CONVERSATION");

      // Candidate leaves
      sendWsMessage(candidateWs, "LEAVE_CONVERSATION", { conversationId });
      await waitForWsMessage(candidateWs, "LEFT_CONVERSATION");

      // Agent sends message
      sendWsMessage(agentWs, "SEND_MESSAGE", {
        conversationId,
        content: "Are you there?",
      });

      // Collect messages on candidate's side
      const messages = await collectMessages(candidateWs, 300);
      const newMessages = messages.filter((m) => m.event === "NEW_MESSAGE");
      expect(newMessages.length).toBe(0);

      closeMultipleWebSockets([candidateWs, agentWs]);
    });

    it("should return ERROR for supervisor trying to leave", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const ws = await createWebSocket(supervisor.token);
      sendWsMessage(ws, "LEAVE_CONVERSATION", { conversationId });

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Forbidden for this role");

      closeWebSocket(ws);
    });

    it("should return ERROR for admin trying to leave", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");
      const admin = await createUser("admin");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const ws = await createWebSocket(admin.token);
      sendWsMessage(ws, "LEAVE_CONVERSATION", { conversationId });

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Forbidden for this role");

      closeWebSocket(ws);
    });
  });

  describe("CLOSE_CONVERSATION (WebSocket)", () => {
    it("should allow agent to close assigned conversation", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      const [candidateWs, agentWs] = await createMultipleWebSockets([
        candidate.token,
        agent.token,
      ]);

      // Both join (agent joining changes status to "assigned")
      sendWsMessage(candidateWs, "JOIN_CONVERSATION", { conversationId });
      sendWsMessage(agentWs, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(candidateWs, "JOINED_CONVERSATION");
      await waitForWsMessage(agentWs, "JOINED_CONVERSATION");

      // Agent closes conversation
      sendWsMessage(agentWs, "CLOSE_CONVERSATION", { conversationId });

      // Candidate should receive CONVERSATION_CLOSED
      const message = await waitForWsMessage(candidateWs, "CONVERSATION_CLOSED");
      expect(message.event).toBe("CONVERSATION_CLOSED");
      expect(message.data.conversationId).toBe(conversationId);

      closeMultipleWebSockets([candidateWs, agentWs]);

      // Verify conversation is closed via HTTP
      const response = await get(`/conversations/${conversationId}`, candidate.token);
      expect(response.data.data.status).toBe("closed");
    });

    it("should persist messages to MongoDB when closing", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      const [candidateWs, agentWs] = await createMultipleWebSockets([
        candidate.token,
        agent.token,
      ]);

      // Join
      sendWsMessage(candidateWs, "JOIN_CONVERSATION", { conversationId });
      sendWsMessage(agentWs, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(candidateWs, "JOINED_CONVERSATION");
      await waitForWsMessage(agentWs, "JOINED_CONVERSATION");

      // Exchange messages
      sendWsMessage(candidateWs, "SEND_MESSAGE", {
        conversationId,
        content: "Hello!",
      });
      await waitForWsMessage(agentWs, "NEW_MESSAGE");

      sendWsMessage(agentWs, "SEND_MESSAGE", {
        conversationId,
        content: "Hi, how can I help?",
      });
      await waitForWsMessage(candidateWs, "NEW_MESSAGE");

      // Close
      sendWsMessage(agentWs, "CLOSE_CONVERSATION", { conversationId });
      await waitForWsMessage(candidateWs, "CONVERSATION_CLOSED");

      closeMultipleWebSockets([candidateWs, agentWs]);

      // Verify persisted messages
      const response = await get(`/conversations/${conversationId}`, candidate.token);
      expect(response.data.data.status).toBe("closed");
      expect(response.data.data.messages.length).toBe(2);
      expect(response.data.data.messages[0].content).toBe("Hello!");
      expect(response.data.data.messages[1].content).toBe("Hi, how can I help?");
    });

    it("should return ERROR when conversation not yet assigned", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      // Assign but don't join (status remains "open")
      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      const agentWs = await createWebSocket(agent.token);
      sendWsMessage(agentWs, "CLOSE_CONVERSATION", { conversationId });

      const message = await waitForWsMessage(agentWs, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Conversation not yet assigned");

      closeWebSocket(agentWs);
    });

    it("should return ERROR when agent not assigned to conversation", async () => {
      const supervisor = await createUser("supervisor");
      const agent1 = await createUser("agent", supervisor._id);
      const agent2 = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent1._id },
        supervisor.token
      );

      // agent1 joins (changes status to assigned)
      const agent1Ws = await createWebSocket(agent1.token);
      sendWsMessage(agent1Ws, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(agent1Ws, "JOINED_CONVERSATION");
      closeWebSocket(agent1Ws);

      // agent2 tries to close
      const agent2Ws = await createWebSocket(agent2.token);
      sendWsMessage(agent2Ws, "CLOSE_CONVERSATION", { conversationId });

      const message = await waitForWsMessage(agent2Ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Not allowed to access this conversation");

      closeWebSocket(agent2Ws);
    });

    it("should return ERROR when candidate tries to close", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      const [candidateWs, agentWs] = await createMultipleWebSockets([
        candidate.token,
        agent.token,
      ]);

      sendWsMessage(candidateWs, "JOIN_CONVERSATION", { conversationId });
      sendWsMessage(agentWs, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(candidateWs, "JOINED_CONVERSATION");
      await waitForWsMessage(agentWs, "JOINED_CONVERSATION");

      // Candidate tries to close
      sendWsMessage(candidateWs, "CLOSE_CONVERSATION", { conversationId });

      const message = await waitForWsMessage(candidateWs, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Forbidden for this role");

      closeMultipleWebSockets([candidateWs, agentWs]);
    });

    it("should return ERROR when supervisor tries to close via WebSocket", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      // Agent joins to make status "assigned"
      const agentWs = await createWebSocket(agent.token);
      sendWsMessage(agentWs, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(agentWs, "JOINED_CONVERSATION");
      closeWebSocket(agentWs);

      // Supervisor tries to close via WS
      const supervisorWs = await createWebSocket(supervisor.token);
      sendWsMessage(supervisorWs, "CLOSE_CONVERSATION", { conversationId });

      const message = await waitForWsMessage(supervisorWs, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Forbidden for this role");

      closeWebSocket(supervisorWs);
    });

    it("should return ERROR when admin tries to close via WebSocket", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");
      const admin = await createUser("admin");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      // Agent joins to make status "assigned"
      const agentWs = await createWebSocket(agent.token);
      sendWsMessage(agentWs, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(agentWs, "JOINED_CONVERSATION");
      closeWebSocket(agentWs);

      // Admin tries to close via WS
      const adminWs = await createWebSocket(admin.token);
      sendWsMessage(adminWs, "CLOSE_CONVERSATION", { conversationId });

      const message = await waitForWsMessage(adminWs, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Forbidden for this role");

      closeWebSocket(adminWs);
    });

    it("should return ERROR when closing already closed conversation", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      // Agent joins and closes
      const agentWs1 = await createWebSocket(agent.token);
      sendWsMessage(agentWs1, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(agentWs1, "JOINED_CONVERSATION");
      sendWsMessage(agentWs1, "CLOSE_CONVERSATION", { conversationId });
      await wait(200);
      closeWebSocket(agentWs1);

      // Try to close again
      const agentWs2 = await createWebSocket(agent.token);
      sendWsMessage(agentWs2, "CLOSE_CONVERSATION", { conversationId });

      const message = await waitForWsMessage(agentWs2, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Conversation already closed");

      closeWebSocket(agentWs2);
    });
  });

  describe("WebSocket Disconnect and Reconnect", () => {
    it("should allow rejoin after disconnect", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      // First connection
      const ws1 = await createWebSocket(candidate.token);
      sendWsMessage(ws1, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(ws1, "JOINED_CONVERSATION");
      closeWebSocket(ws1);

      await wait(100);

      // Second connection
      const ws2 = await createWebSocket(candidate.token);
      sendWsMessage(ws2, "JOIN_CONVERSATION", { conversationId });
      const message = await waitForWsMessage(ws2, "JOINED_CONVERSATION");

      expect(message.event).toBe("JOINED_CONVERSATION");
      closeWebSocket(ws2);
    });

    it("should preserve in-memory messages after disconnect", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      // Send message
      const ws1 = await createWebSocket(candidate.token);
      sendWsMessage(ws1, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(ws1, "JOINED_CONVERSATION");

      sendWsMessage(ws1, "SEND_MESSAGE", {
        conversationId,
        content: "Test message",
      });
      await wait(100);
      closeWebSocket(ws1);

      // Verify message persists
      const response = await get(`/conversations/${conversationId}`, candidate.token);
      expect(response.data.data.messages.length).toBe(1);
      expect(response.data.data.messages[0].content).toBe("Test message");
    });
  });

  describe("Unknown WebSocket Events", () => {
    it("should return ERROR for unknown event", async () => {
      const candidate = await createUser("candidate");
      const ws = await createWebSocket(candidate.token);

      sendWsMessage(ws, "UNKNOWN_EVENT", {});

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Unknown event");

      closeWebSocket(ws);
    });

    it("should return ERROR for invalid JSON message", async () => {
      const candidate = await createUser("candidate");
      const ws = await createWebSocket(candidate.token);

      ws.send("invalid json");

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Invalid message format");

      closeWebSocket(ws);
    });
  });

  describe("WebSocket Schema Validation", () => {
    it("should return ERROR for JOIN_CONVERSATION without conversationId", async () => {
      const candidate = await createUser("candidate");
      const ws = await createWebSocket(candidate.token);

      sendWsMessage(ws, "JOIN_CONVERSATION", {});

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Invalid request schema");

      closeWebSocket(ws);
    });

    it("should return ERROR for SEND_MESSAGE without content", async () => {
      const supervisor = await createUser("supervisor");
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      const ws = await createWebSocket(candidate.token);
      sendWsMessage(ws, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(ws, "JOINED_CONVERSATION");

      sendWsMessage(ws, "SEND_MESSAGE", { conversationId });

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Invalid request schema");

      closeWebSocket(ws);
    });

    it("should return ERROR for LEAVE_CONVERSATION without conversationId", async () => {
      const candidate = await createUser("candidate");
      const ws = await createWebSocket(candidate.token);

      sendWsMessage(ws, "LEAVE_CONVERSATION", {});

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Invalid request schema");

      closeWebSocket(ws);
    });

    it("should return ERROR for CLOSE_CONVERSATION without conversationId", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const ws = await createWebSocket(agent.token);

      sendWsMessage(ws, "CLOSE_CONVERSATION", {});

      const message = await waitForWsMessage(ws, "ERROR");
      expect(message.event).toBe("ERROR");
      expect(message.data.message).toBe("Invalid request schema");

      closeWebSocket(ws);
    });
  });

  describe("NEW_MESSAGE Event Structure", () => {
    it("should broadcast NEW_MESSAGE with correct structure", async () => {
      const supervisor = await createUser("supervisor");
      const agent = await createUser("agent", supervisor._id);
      const candidate = await createUser("candidate");

      const convResponse = await post(
        "/conversations",
        { supervisorId: supervisor._id },
        candidate.token
      );
      const conversationId = convResponse.data.data._id;

      await post(
        `/conversations/${conversationId}/assign`,
        { agentId: agent._id },
        supervisor.token
      );

      const [candidateWs, agentWs] = await createMultipleWebSockets([
        candidate.token,
        agent.token,
      ]);

      sendWsMessage(candidateWs, "JOIN_CONVERSATION", { conversationId });
      sendWsMessage(agentWs, "JOIN_CONVERSATION", { conversationId });
      await waitForWsMessage(candidateWs, "JOINED_CONVERSATION");
      await waitForWsMessage(agentWs, "JOINED_CONVERSATION");

      // Agent sends message
      sendWsMessage(agentWs, "SEND_MESSAGE", {
        conversationId,
        content: "Test message content",
      });

      const message = await waitForWsMessage(candidateWs, "NEW_MESSAGE");

      // Verify structure matches spec
      expect(message.event).toBe("NEW_MESSAGE");
      expect(message.data).toHaveProperty("conversationId");
      expect(message.data).toHaveProperty("senderId");
      expect(message.data).toHaveProperty("senderRole");
      expect(message.data).toHaveProperty("content");
      expect(message.data).toHaveProperty("createdAt");
      expect(message.data.conversationId).toBe(conversationId);
      expect(message.data.senderRole).toBe("agent");
      expect(message.data.content).toBe("Test message content");
      expect(message.data.senderId).toBe(agent._id);

      closeMultipleWebSockets([candidateWs, agentWs]);
    });
  });
});

// ============================================
// INTEGRATION TESTS
// ============================================

describe("Integration Tests", () => {
  it("should complete full conversation lifecycle", async () => {
    // Setup users
    const admin = await createUser("admin");
    const supervisor = await createUser("supervisor");
    const agent = await createUser("agent", supervisor._id);
    const candidate = await createUser("candidate");

    // 1. Candidate creates conversation
    const convResponse = await post(
      "/conversations",
      { supervisorId: supervisor._id },
      candidate.token
    );
    expect(convResponse.status).toBe(201);
    const conversationId = convResponse.data.data._id;

    // 2. Supervisor assigns agent
    const assignResponse = await post(
      `/conversations/${conversationId}/assign`,
      { agentId: agent._id },
      supervisor.token
    );
    expect(assignResponse.status).toBe(200);

    // 3. Both join via WebSocket
    const [candidateWs, agentWs] = await createMultipleWebSockets([
      candidate.token,
      agent.token,
    ]);

    sendWsMessage(candidateWs, "JOIN_CONVERSATION", { conversationId });
    sendWsMessage(agentWs, "JOIN_CONVERSATION", { conversationId });
    await waitForWsMessage(candidateWs, "JOINED_CONVERSATION");
    await waitForWsMessage(agentWs, "JOINED_CONVERSATION");

    // 4. Exchange messages
    sendWsMessage(candidateWs, "SEND_MESSAGE", {
      conversationId,
      content: "I have a problem",
    });
    await waitForWsMessage(agentWs, "NEW_MESSAGE");

    sendWsMessage(agentWs, "SEND_MESSAGE", {
      conversationId,
      content: "How can I help you?",
    });
    await waitForWsMessage(candidateWs, "NEW_MESSAGE");

    // 5. Agent closes conversation
    sendWsMessage(agentWs, "CLOSE_CONVERSATION", { conversationId });
    await waitForWsMessage(candidateWs, "CONVERSATION_CLOSED");

    closeMultipleWebSockets([candidateWs, agentWs]);

    // 6. Verify conversation is closed and messages persisted
    const getResponse = await get(`/conversations/${conversationId}`, admin.token);
    expect(getResponse.data.data.status).toBe("closed");
    expect(getResponse.data.data.messages.length).toBe(2);

    // 7. Check analytics
    const analyticsResponse = await get("/admin/analytics", admin.token);
    expect(analyticsResponse.status).toBe(200);
  });

  it("should handle multiple simultaneous conversations", async () => {
    const supervisor = await createUser("supervisor");
    const agent1 = await createUser("agent", supervisor._id);
    const agent2 = await createUser("agent", supervisor._id);
    const candidate1 = await createUser("candidate");
    const candidate2 = await createUser("candidate");

    // Create two conversations
    const conv1Response = await post(
      "/conversations",
      { supervisorId: supervisor._id },
      candidate1.token
    );
    const conv2Response = await post(
      "/conversations",
      { supervisorId: supervisor._id },
      candidate2.token
    );

    const conv1Id = conv1Response.data.data._id;
    const conv2Id = conv2Response.data.data._id;

    // Assign agents
    await post(
      `/conversations/${conv1Id}/assign`,
      { agentId: agent1._id },
      supervisor.token
    );
    await post(
      `/conversations/${conv2Id}/assign`,
      { agentId: agent2._id },
      supervisor.token
    );

    // Connect all participants
    const [c1Ws, c2Ws, a1Ws, a2Ws] = await createMultipleWebSockets([
      candidate1.token,
      candidate2.token,
      agent1.token,
      agent2.token,
    ]);

    // Join conversations and wait in parallel
    sendWsMessage(c1Ws, "JOIN_CONVERSATION", { conversationId: conv1Id });
    sendWsMessage(c2Ws, "JOIN_CONVERSATION", { conversationId: conv2Id });
    sendWsMessage(a1Ws, "JOIN_CONVERSATION", { conversationId: conv1Id });
    sendWsMessage(a2Ws, "JOIN_CONVERSATION", { conversationId: conv2Id });

    await Promise.all([
      waitForWsMessage(c1Ws, "JOINED_CONVERSATION"),
      waitForWsMessage(c2Ws, "JOINED_CONVERSATION"),
      waitForWsMessage(a1Ws, "JOINED_CONVERSATION"),
      waitForWsMessage(a2Ws, "JOINED_CONVERSATION"),
    ]);

    // Start listening for NEW_MESSAGE BEFORE sending (to avoid race condition)
    const msg1Promise = waitForWsMessage(a1Ws, "NEW_MESSAGE");
    const msg2Promise = waitForWsMessage(a2Ws, "NEW_MESSAGE");

    // Send messages in both conversations
    sendWsMessage(c1Ws, "SEND_MESSAGE", { conversationId: conv1Id, content: "Conv1 msg" });
    sendWsMessage(c2Ws, "SEND_MESSAGE", { conversationId: conv2Id, content: "Conv2 msg" });

    // Wait for both messages
    const [msg1, msg2] = await Promise.all([msg1Promise, msg2Promise]);

    // Verify messages are isolated
    expect(msg1.data.conversationId).toBe(conv1Id);
    expect(msg1.data.content).toBe("Conv1 msg");
    expect(msg2.data.conversationId).toBe(conv2Id);
    expect(msg2.data.content).toBe("Conv2 msg");

    closeMultipleWebSockets([c1Ws, c2Ws, a1Ws, a2Ws]);
  });

  it("should allow candidate to create new conversation after previous one is closed", async () => {
    const supervisor = await createUser("supervisor");
    const agent = await createUser("agent", supervisor._id);
    const candidate = await createUser("candidate");

    // Create and close first conversation
    const conv1Response = await post(
      "/conversations",
      { supervisorId: supervisor._id },
      candidate.token
    );
    const conv1Id = conv1Response.data.data._id;

    await post(
      `/conversations/${conv1Id}/assign`,
      { agentId: agent._id },
      supervisor.token
    );

    const [candidateWs, agentWs] = await createMultipleWebSockets([
      candidate.token,
      agent.token,
    ]);

    sendWsMessage(candidateWs, "JOIN_CONVERSATION", { conversationId: conv1Id });
    sendWsMessage(agentWs, "JOIN_CONVERSATION", { conversationId: conv1Id });
    await waitForWsMessage(candidateWs, "JOINED_CONVERSATION");
    await waitForWsMessage(agentWs, "JOINED_CONVERSATION");

    sendWsMessage(agentWs, "CLOSE_CONVERSATION", { conversationId: conv1Id });
    await waitForWsMessage(candidateWs, "CONVERSATION_CLOSED");

    closeMultipleWebSockets([candidateWs, agentWs]);

    // Create second conversation
    const conv2Response = await post(
      "/conversations",
      { supervisorId: supervisor._id },
      candidate.token
    );

    expect(conv2Response.status).toBe(201);
    expect(conv2Response.data.data._id).not.toBe(conv1Id);
  });

  it("should handle agent reassignment correctly", async () => {
    const supervisor = await createUser("supervisor");
    const agent1 = await createUser("agent", supervisor._id);
    const agent2 = await createUser("agent", supervisor._id);
    const candidate = await createUser("candidate");

    const convResponse = await post(
      "/conversations",
      { supervisorId: supervisor._id },
      candidate.token
    );
    const conversationId = convResponse.data.data._id;

    // Assign agent1
    await post(
      `/conversations/${conversationId}/assign`,
      { agentId: agent1._id },
      supervisor.token
    );

    // Agent1 joins
    const agent1Ws = await createWebSocket(agent1.token);
    sendWsMessage(agent1Ws, "JOIN_CONVERSATION", { conversationId });
    await waitForWsMessage(agent1Ws, "JOINED_CONVERSATION");

    // Reassign to agent2
    await post(
      `/conversations/${conversationId}/assign`,
      { agentId: agent2._id },
      supervisor.token
    );

    // Agent1 should now get error when trying to access
    closeWebSocket(agent1Ws);
    const agent1Ws2 = await createWebSocket(agent1.token);
    sendWsMessage(agent1Ws2, "JOIN_CONVERSATION", { conversationId });
    const errorMsg = await waitForWsMessage(agent1Ws2, "ERROR");
    expect(errorMsg.data.message).toBe("Not allowed to access this conversation");
    closeWebSocket(agent1Ws2);

    // Agent2 can access
    const getResponse = await get(`/conversations/${conversationId}`, agent2.token);
    expect(getResponse.status).toBe(200);
  });
});
