import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../context/AuthContext";
import { NewScan } from "./NewScan";

function renderNewScan() {
  return render(
    <MemoryRouter initialEntries={["/scans/new"]}>
      <AuthProvider>
        <Routes>
          <Route path="/scans/new" element={<NewScan />} />
          <Route path="/scans/:scanId/progress" element={<div>Progress page</div>} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}

describe("NewScan", () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    globalThis.fetch = vi.fn();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it("shows a validation error when the target is empty", async () => {
    const user = userEvent.setup();
    renderNewScan();

    await user.click(screen.getByRole("button", { name: "Start Scan" }));

    expect(await screen.findByText("Target IP or hostname is required.")).toBeInTheDocument();
    expect(screen.queryByText("Progress page")).not.toBeInTheDocument();
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });

  it("shows a validation error for an invalid target", async () => {
    const user = userEvent.setup();
    renderNewScan();

    await user.type(screen.getByLabelText("Target IP / Hostname"), "not a valid host!!");
    await user.click(screen.getByRole("button", { name: "Start Scan" }));

    expect(
      await screen.findByText("Enter a valid IPv4 address, CIDR range, or hostname."),
    ).toBeInTheDocument();
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });

  it("navigates to the scan progress page after the backend accepts the scan", async () => {
    vi.mocked(globalThis.fetch).mockResolvedValueOnce({
      ok: true,
      status: 202,
      json: async () => ({ scan_id: "scan-abc123" }),
    } as Response);

    const user = userEvent.setup();
    renderNewScan();

    await user.type(screen.getByLabelText("Target IP / Hostname"), "10.0.1.12");
    await user.click(screen.getByRole("button", { name: "Start Scan" }));

    expect(await screen.findByText("Progress page")).toBeInTheDocument();
    expect(globalThis.fetch).toHaveBeenCalledWith(
      expect.stringContaining("/api/scans"),
      expect.objectContaining({ method: "POST" }),
    );
    const [, request] = vi.mocked(globalThis.fetch).mock.calls[0];
    expect(JSON.parse(request?.body as string)).toMatchObject({
      protocol: "tcp",
      include_non_open: false,
      scan_mode: "common",
    });
  });

  for (const protocol of ["udp", "both"] as const) {
    it(`switches Full to Quick and submits non-open checks for ${protocol}`, async () => {
      vi.mocked(globalThis.fetch).mockResolvedValueOnce({
        ok: true,
        status: 202,
        json: async () => ({ scan_id: "scan-udp123" }),
      } as Response);
      const user = userEvent.setup();
      renderNewScan();

      const protocolSelect = screen.getByLabelText("Protocol");
      const scanType = screen.getByLabelText("Scan Type");
      const full = screen.getByRole("option", { name: /Full/ });
      expect(protocolSelect).toHaveValue("tcp");
      expect(full).not.toBeDisabled();
      await user.selectOptions(scanType, "full");
      expect(scanType).toHaveValue("full");
      await user.selectOptions(protocolSelect, protocol);
      expect(scanType).toHaveValue("quick");
      expect(full).toBeDisabled();
      await user.selectOptions(scanType, "full");
      expect(scanType).toHaveValue("quick");
      expect(screen.getByText(/12 common UDP ports/)).toBeInTheDocument();

      await user.type(screen.getByLabelText("Target IP / Hostname"), "127.0.0.1");
      await user.click(screen.getByRole("button", { name: "Start Scan" }));
      expect(await screen.findByText("Progress page")).toBeInTheDocument();
      const [, request] = vi.mocked(globalThis.fetch).mock.calls[0];
      expect(JSON.parse(request?.body as string)).toMatchObject({
        protocol,
        include_non_open: true,
        scan_mode: "common",
      });
    });
  }

  it("allows Custom UDP and restores Full when switching back to TCP", async () => {
    const user = userEvent.setup();
    renderNewScan();
    const protocol = screen.getByLabelText("Protocol");
    const scanType = screen.getByLabelText("Scan Type");
    await user.selectOptions(protocol, "udp");
    await user.selectOptions(scanType, "custom");
    expect(scanType).toHaveValue("custom");
    await user.selectOptions(protocol, "tcp");
    expect(screen.getByRole("option", { name: /Full/ })).not.toBeDisabled();
    expect(scanType).toHaveValue("custom");
  });

  it("does not submit twice when Start Scan is clicked repeatedly before the response arrives", async () => {
    let resolveFetch: (value: Response) => void;
    vi.mocked(globalThis.fetch).mockReturnValueOnce(
      new Promise((resolve) => {
        resolveFetch = resolve;
      }),
    );

    const user = userEvent.setup();
    renderNewScan();

    await user.type(screen.getByLabelText("Target IP / Hostname"), "10.0.1.12");
    const submitButton = screen.getByRole("button", { name: "Start Scan" });

    await user.click(submitButton);
    expect(submitButton).toBeDisabled();
    await user.click(submitButton); // second click while the first request is still pending
    await user.click(submitButton);

    resolveFetch!({
      ok: true,
      status: 202,
      json: async () => ({ scan_id: "scan-abc123" }),
    } as Response);

    expect(await screen.findByText("Progress page")).toBeInTheDocument();
    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
  });

  it("shows a connection error when the backend is unreachable", async () => {
    vi.mocked(globalThis.fetch).mockRejectedValueOnce(new TypeError("Failed to fetch"));

    const user = userEvent.setup();
    renderNewScan();

    await user.type(screen.getByLabelText("Target IP / Hostname"), "10.0.1.12");
    await user.click(screen.getByRole("button", { name: "Start Scan" }));

    expect(await screen.findByText("Backend unavailable")).toBeInTheDocument();
    expect(
      screen.getByText("Could not reach the scan service. Confirm the backend is running."),
    ).toBeInTheDocument();
  });

  it("surfaces a server-side validation error (HTTP 400) under the target field", async () => {
    vi.mocked(globalThis.fetch).mockResolvedValueOnce({
      ok: false,
      status: 400,
      json: async () => ({ errors: [{ message: "Unsupported scan mode." }] }),
    } as Response);

    const user = userEvent.setup();
    renderNewScan();

    await user.type(screen.getByLabelText("Target IP / Hostname"), "10.0.1.12");
    await user.click(screen.getByRole("button", { name: "Start Scan" }));

    expect(await screen.findByText("Unsupported scan mode.")).toBeInTheDocument();
    expect(screen.queryByText("Progress page")).not.toBeInTheDocument();
  });
});
