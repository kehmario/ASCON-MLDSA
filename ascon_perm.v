// ============================================================================
// ascon_perm.v  -  Ascon permutation engine (NIST SP 800-232 / Ascon-AEAD128)
//
// Computes p^12 (full=1) or p^8 (full=0) on a 320-bit state, one round per
// clock cycle. The round function is the standard Ascon round: constant
// addition into x2, the 5-bit chi/keccak S-box, and the linear diffusion
// layer. Round-constant schedule matches the reference: p^12 uses RC[0..11],
// p^8 uses RC[4..11].
//
// State packing (matches ascon_aead_core): {x0,x1,x2,x3,x4}, x0 in the MSBs.
//   state[319:256]=x0  [255:192]=x1  [191:128]=x2  [127:64]=x3  [63:0]=x4
//
// Handshake: pulse `start` with `state_in`/`full` held valid for that cycle.
// `done` pulses high for one cycle when `state_out` is valid.
// ============================================================================
`default_nettype none

module ascon_perm (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,       // 1-cycle start strobe
    input  wire         full,        // 1 => 12 rounds (p^a), 0 => 8 rounds (p^b)
    input  wire [319:0] state_in,
    output reg  [319:0] state_out,
    output reg          done,
    output wire         busy
);
    // --- round constant lookup (index 0..11) -------------------------------
    function [7:0] rc;
        input [3:0] i;
        begin
            case (i)
                4'd0:  rc = 8'hf0;
                4'd1:  rc = 8'he1;
                4'd2:  rc = 8'hd2;
                4'd3:  rc = 8'hc3;
                4'd4:  rc = 8'hb4;
                4'd5:  rc = 8'ha5;
                4'd6:  rc = 8'h96;
                4'd7:  rc = 8'h87;
                4'd8:  rc = 8'h78;
                4'd9:  rc = 8'h69;
                4'd10: rc = 8'h5a;
                default: rc = 8'h4b;
            endcase
        end
    endfunction

    // --- 64-bit rotate right ----------------------------------------------
    function [63:0] ror;
        input [63:0] x;
        input integer n;
        begin
            ror = (x >> n) | (x << (64 - n));
        end
    endfunction

    // --- one Ascon round on a packed 320-bit state ------------------------
    function [319:0] round_fn;
        input [319:0] s;
        input [7:0]   c;
        reg [63:0] x0, x1, x2, x3, x4;
        reg [63:0] t0, t1, t2, t3, t4;
        begin
            x0 = s[319:256]; x1 = s[255:192]; x2 = s[191:128];
            x3 = s[127:64];  x4 = s[63:0];

            // constant addition (into low byte of x2)
            x2 = x2 ^ {56'd0, c};

            // substitution layer (chi / keccak S-box, bit-sliced)
            x0 = x0 ^ x4;  x4 = x4 ^ x3;  x2 = x2 ^ x1;
            t0 = x0 ^ (~x1 & x2);
            t1 = x1 ^ (~x2 & x3);
            t2 = x2 ^ (~x3 & x4);
            t3 = x3 ^ (~x4 & x0);
            t4 = x4 ^ (~x0 & x1);
            t1 = t1 ^ t0;
            t0 = t0 ^ t4;
            t3 = t3 ^ t2;
            t2 = ~t2;

            // linear diffusion layer
            x0 = t0 ^ ror(t0, 19) ^ ror(t0, 28);
            x1 = t1 ^ ror(t1, 61) ^ ror(t1, 39);
            x2 = t2 ^ ror(t2,  1) ^ ror(t2,  6);
            x3 = t3 ^ ror(t3, 10) ^ ror(t3, 17);
            x4 = t4 ^ ror(t4,  7) ^ ror(t4, 41);

            round_fn = {x0, x1, x2, x3, x4};
        end
    endfunction

    // --- sequential control ------------------------------------------------
    reg        running;
    reg [3:0]  idx;        // current round-constant index (0..11)
    reg [319:0] s_reg;

    assign busy = running;

    always @(posedge clk) begin
        if (!rst_n) begin
            running   <= 1'b0;
            done      <= 1'b0;
            idx       <= 4'd0;
            s_reg     <= 320'd0;
            state_out <= 320'd0;
        end else begin
            done <= 1'b0;
            if (start && !running) begin
                s_reg   <= state_in;
                idx     <= full ? 4'd0 : 4'd4;
                running <= 1'b1;
            end else if (running) begin
                s_reg <= round_fn(s_reg, rc(idx));
                if (idx == 4'd11) begin
                    running   <= 1'b0;
                    done      <= 1'b1;
                    state_out <= round_fn(s_reg, rc(idx));
                end else begin
                    idx <= idx + 4'd1;
                end
            end
        end
    end
endmodule

`default_nettype wire
