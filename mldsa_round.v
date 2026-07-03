// ============================================================================
// mldsa_round.v  -  ML-DSA (FIPS 204) rounding and hint operations.
//
// Per-coefficient operations over 256-coeff signed polynomials, q = 8380417.
//   op = 0  POWER2ROUND  in A(r)      -> A=r1, B=r0     (d=13)
//   op = 1  DECOMPOSE    in A(r)      -> A=r1, B=r0
//   op = 2  MAKEHINT     in A(r),B(z) -> A=hint(0/1)
//   op = 3  USEHINT      in A(h),B(r) -> A=r1'
// g2_32 selects gamma2 = (q-1)/32 (ML-DSA-65/87) vs (q-1)/88 (ML-DSA-44).
// ============================================================================
`default_nettype none

module mldsa_round (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    input  wire [1:0]  op,
    input  wire        g2_32,
    output reg         busy,
    output reg         done,
    input  wire        a_we,
    input  wire [7:0]  a_waddr,
    input  wire signed [31:0] a_wdata,
    input  wire [7:0]  a_raddr,
    output reg  signed [31:0] a_rdata,
    input  wire        b_we,
    input  wire [7:0]  b_waddr,
    input  wire signed [31:0] b_wdata,
    input  wire [7:0]  b_raddr,
    output reg  signed [31:0] b_rdata
);
    localparam signed [31:0] Q     = 32'sd8380417;
    localparam signed [31:0] QH    = 32'sd4190208;   // (q-1)/2
    localparam integer D           = 13;

    function signed [31:0] caddq;
        input signed [31:0] a;
        reg signed [31:0] t;
        begin
            t = a;
            if (t < 0)  t = t + Q;
            if (t >= Q) t = t - Q;
            caddq = t;
        end
    endfunction

    // HighBits: a1 from decompose. `ain` assumed already in [0,q).
    function signed [31:0] dec_hi;
        input signed [31:0] ain;
        input g2;
        reg signed [31:0] a1;
        begin
            a1 = (ain + 32'sd127) >> 7;
            if (g2) begin
                a1 = (a1 * 32'sd1025 + 32'sd2097152) >> 22;   // +2^21
                a1 = a1 & 32'sd15;
            end else begin
                a1 = (a1 * 32'sd11275 + 32'sd8388608) >> 24;  // +2^23
                a1 = a1 ^ (($signed(32'sd43 - a1) >>> 31) & a1);
            end
            dec_hi = a1;
        end
    endfunction

    // low part a0 given caddq'd ain and its a1
    function signed [31:0] dec_lo;
        input signed [31:0] ain;
        input signed [31:0] a1;
        input g2;
        reg signed [31:0] g2v, a0;
        begin
            g2v = g2 ? 32'sd261888 : 32'sd95232;
            a0  = ain - a1 * (g2v <<< 1);
            a0  = a0 - (($signed(QH - a0) >>> 31) & Q);
            dec_lo = a0;
        end
    endfunction

    reg signed [31:0] pa [0:255];
    reg signed [31:0] pb [0:255];

    always @(posedge clk) begin
        if (a_we) pa[a_waddr] <= a_wdata;
        if (b_we) pb[b_waddr] <= b_wdata;
        a_rdata <= pa[a_raddr];
        b_rdata <= pb[b_raddr];
    end

    localparam [1:0] S_IDLE=2'd0, S_RUN=2'd1, S_DONE=2'd2;
    reg [1:0] st;
    reg [1:0] cur_op;
    reg       cur_g2;
    reg [8:0] idx;

    reg signed [31:0] ca, rz, a1v, a0v, hi_r, hi_rz, res, hh;

    always @(posedge clk) begin
        if (!rst_n) begin
            st <= S_IDLE; busy <= 0; done <= 0;
        end else begin
            done <= 1'b0;
            case (st)
            S_IDLE: if (start) begin
                cur_op <= op; cur_g2 <= g2_32; idx <= 0; busy <= 1'b1; st <= S_RUN;
            end
            S_RUN: begin
                case (cur_op)
                2'd0: begin // POWER2ROUND
                    ca  = caddq(pa[idx[7:0]]);
                    a1v = (ca + 32'sd4095) >> D;
                    a0v = ca - (a1v <<< D);
                    pa[idx[7:0]] <= a1v;
                    pb[idx[7:0]] <= a0v;
                end
                2'd1: begin // DECOMPOSE
                    ca  = caddq(pa[idx[7:0]]);
                    a1v = dec_hi(ca, cur_g2);
                    a0v = dec_lo(ca, a1v, cur_g2);
                    pa[idx[7:0]] <= a1v;
                    pb[idx[7:0]] <= a0v;
                end
                2'd2: begin // MAKEHINT: A=r, B=z -> A=hint
                    ca    = caddq(pa[idx[7:0]]);
                    rz    = caddq(ca + pb[idx[7:0]]);
                    hi_r  = dec_hi(ca, cur_g2);
                    hi_rz = dec_hi(rz, cur_g2);
                    pa[idx[7:0]] <= (hi_r != hi_rz) ? 32'sd1 : 32'sd0;
                end
                default: begin // USEHINT: A=h, B=r -> A=r1'
                    hh  = pa[idx[7:0]];
                    ca  = caddq(pb[idx[7:0]]);
                    a1v = dec_hi(ca, cur_g2);
                    a0v = dec_lo(ca, a1v, cur_g2);
                    if (hh == 32'sd0) res = a1v;
                    else if (cur_g2)
                        res = (a0v > 0) ? ((a1v + 32'sd1) & 32'sd15)
                                        : ((a1v - 32'sd1) & 32'sd15);
                    else if (a0v > 0) res = (a1v == 32'sd43) ? 32'sd0  : a1v + 32'sd1;
                    else              res = (a1v == 32'sd0 ) ? 32'sd43 : a1v - 32'sd1;
                    pa[idx[7:0]] <= res;
                end
                endcase
                if (idx == 9'd255) st <= S_DONE;
                else idx <= idx + 9'd1;
            end
            S_DONE: begin done <= 1'b1; busy <= 1'b0; st <= S_IDLE; end
            endcase
        end
    end
endmodule

`default_nettype wire
