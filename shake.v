// ============================================================================
// shake.v  -  SHAKE-128 / SHAKE-256 extendable-output function (FIPS 202).
//
// Absorbs msg_len bytes from an internal byte memory (write port), applies the
// SHAKE domain suffix (0x1F .. 0x80) and the sponge padding, then squeezes
// out_len bytes into an internal output byte memory (read port, 1-cycle
// latency). mode256 selects the rate: SHAKE-128 r=168, SHAKE-256 r=136.
// ============================================================================
`default_nettype none

module shake #(
    parameter integer MSG_MAX = 2048,
    parameter integer OUT_MAX = 2048,
    parameter integer AW      = 12
) (
    input  wire            clk,
    input  wire            rst_n,
    input  wire            mode256,         // 0 = SHAKE128, 1 = SHAKE256
    input  wire [15:0]     msg_len,
    input  wire [15:0]     out_len,
    input  wire            start,
    output reg             busy,
    output reg             done,
    // message input byte memory
    input  wire            msg_we,
    input  wire [AW-1:0]   msg_waddr,
    input  wire [7:0]      msg_wdata,
    // output byte memory (read)
    input  wire [AW-1:0]   out_raddr,
    output reg  [7:0]      out_rdata
);
    reg [7:0] msgmem [0:MSG_MAX-1];
    reg [7:0] outmem [0:OUT_MAX-1];

    always @(posedge clk) begin
        if (msg_we) msgmem[msg_waddr] <= msg_wdata;
        out_rdata <= outmem[out_raddr];
    end

    wire [15:0] RATE = mode256 ? 16'd136 : 16'd168;

    // ---- keccak permutation ----
    reg  [1599:0] state;
    reg           k_start;
    wire [1599:0] k_out;
    wire          k_done, k_busy;

    keccakf u_f (
        .clk(clk), .rst_n(rst_n), .start(k_start),
        .state_in(state), .state_out(k_out), .done(k_done), .busy(k_busy)
    );

    localparam [3:0]
        S_IDLE=4'd0, S_ABS=4'd1, S_PAD=4'd2, S_SQ=4'd3,
        S_PGO=4'd4,  S_PWAIT=4'd5, S_FIN=4'd6;
    reg [3:0] st, after_perm;

    reg [15:0] j;        // message byte index
    reg [15:0] pos;      // byte position within current rate block (absorb)
    reg [15:0] sqpos;    // byte position within current rate block (squeeze)
    reg [15:0] oc;       // output bytes produced

    // byte bit-base within the 1600-bit state for rate position p
    function integer base_of;
        input [15:0] p;
        begin
            base_of = 64*(p >> 3) + 8*(p[2:0]);
        end
    endfunction

    reg [1599:0] ns;
    integer pb, lb;

    always @(posedge clk) begin
        if (!rst_n) begin
            st <= S_IDLE; busy <= 0; done <= 0; k_start <= 0;
            j <= 0; pos <= 0; sqpos <= 0; oc <= 0; state <= 1600'd0;
        end else begin
            done    <= 1'b0;
            k_start <= 1'b0;

            case (st)
            S_IDLE: begin
                if (start) begin
                    state <= 1600'd0;
                    j <= 0; pos <= 0; sqpos <= 0; oc <= 0;
                    busy <= 1'b1;
                    st <= S_ABS;
                end
            end

            // ---- absorb one message byte per cycle ----
            S_ABS: begin
                if (j == msg_len) begin
                    st <= S_PAD;
                end else begin
                    state[base_of(pos) +: 8] <= state[base_of(pos) +: 8] ^ msgmem[j[AW-1:0]];
                    j <= j + 16'd1;
                    if (pos == RATE - 16'd1) begin
                        pos        <= 16'd0;
                        after_perm <= S_ABS;
                        st         <= S_PGO;
                    end else begin
                        pos <= pos + 16'd1;
                    end
                end
            end

            // ---- padding (suffix 0x1F at pos, 0x80 at RATE-1) ----
            S_PAD: begin
                ns = state;
                pb = base_of(pos);
                lb = base_of(RATE - 16'd1);
                ns[pb +: 8] = ns[pb +: 8] ^ 8'h1F;
                ns[lb +: 8] = ns[lb +: 8] ^ 8'h80;
                state      <= ns;
                sqpos      <= 16'd0;
                oc         <= 16'd0;
                after_perm <= S_SQ;
                st         <= S_PGO;
            end

            // ---- squeeze ----
            S_SQ: begin
                if (oc == out_len) begin
                    st <= S_FIN;
                end else if (sqpos == RATE) begin
                    sqpos      <= 16'd0;
                    after_perm <= S_SQ;
                    st         <= S_PGO;
                end else begin
                    outmem[oc[AW-1:0]] <= state[base_of(sqpos) +: 8];
                    oc    <= oc + 16'd1;
                    sqpos <= sqpos + 16'd1;
                end
            end

            // ---- run permutation, return to after_perm ----
            S_PGO: begin
                k_start <= 1'b1;
                st <= S_PWAIT;
            end
            S_PWAIT: begin
                if (k_done) begin
                    state <= k_out;
                    st <= after_perm;
                end
            end

            S_FIN: begin
                done <= 1'b1;
                busy <= 1'b0;
                st   <= S_IDLE;
            end
            default: st <= S_IDLE;
            endcase
        end
    end
endmodule

`default_nettype wire
