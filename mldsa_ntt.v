// ============================================================================
// mldsa_ntt.v  -  ML-DSA (FIPS 204) number-theoretic transform engine.
//
// Operates on 256-coefficient polynomials over Z_q, q = 8380417, stored as
// 32-bit signed coefficients. One butterfly per clock. Matches the CRYSTALS-
// Dilithium reference exactly (Montgomery arithmetic, reference zeta order),
// so results are bit-identical to the software reference.
//
//   op = 0  forward NTT on A
//   op = 1  inverse NTT on A (to Montgomery domain, includes 1/256 * mont^2)
//   op = 2  pointwise A[i] <- montgomery_reduce(A[i]*B[i])
//
// Coefficients are written through the A/B write ports before `start`; results
// land in A and are read back through the registered A read port.
// ============================================================================
`default_nettype none

module mldsa_ntt (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    input  wire [1:0]  op,
    output reg         busy,
    output reg         done,
    // polynomial A (in/out)
    input  wire        a_we,
    input  wire [7:0]  a_waddr,
    input  wire signed [31:0] a_wdata,
    input  wire [7:0]  a_raddr,
    output reg  signed [31:0] a_rdata,
    // polynomial B (pointwise operand)
    input  wire        b_we,
    input  wire [7:0]  b_waddr,
    input  wire signed [31:0] b_wdata
);
    localparam signed [31:0] Q    = 32'sd8380417;
    localparam signed [31:0] QINV = 32'sd58728449;   // q^{-1} mod 2^32
    localparam signed [31:0] FSC  = 32'sd41978;       // mont^2 / 256

    // Montgomery reduction: returns a * 2^-32 mod q in (-q, q)
    function signed [31:0] montred;
        input signed [63:0] a;
        reg signed [31:0] lo, t;
        reg signed [63:0] m64, tq;
        begin
            lo   = a[31:0];
            m64  = lo * QINV;          // 64-bit product
            t    = m64[31:0];          // low 32 bits (signed)
            tq   = t * Q;              // 64-bit
            montred = (a - tq) >>> 32; // arithmetic shift, low 32 bits
        end
    endfunction

    // zeta ROM (reference order, signed)
    reg signed [31:0] zeta_rom [0:255];
    initial $readmemh("zetas.mem", zeta_rom);

    // coefficient memories
    reg signed [31:0] pa [0:255];
    reg signed [31:0] pb [0:255];

    always @(posedge clk) begin
        if (a_we) pa[a_waddr] <= a_wdata;
        if (b_we) pb[b_waddr] <= b_wdata;
        a_rdata <= pa[a_raddr];
    end

    localparam [3:0]
        S_IDLE=4'd0, S_NG=4'd1, S_NB=4'd2, S_IG=4'd3, S_IB=4'd4,
        S_SCALE=4'd5, S_PW=4'd6, S_DONE=4'd7;
    reg [3:0] st;
    reg [1:0] cur_op;

    reg [9:0]  len, start_i, j;
    reg [8:0]  kidx;
    reg [8:0]  idx;
    reg signed [31:0] zeta_reg;

    wire [7:0] j8  = j[7:0];
    wire [7:0] jl8 = (j + len);           // j + len, truncated to 8 bits (<256)

    reg signed [31:0] aj, ajl, tt, ssum, sdiff;
    reg signed [63:0] mp;

    always @(posedge clk) begin
        if (!rst_n) begin
            st <= S_IDLE; busy <= 0; done <= 0;
        end else begin
            done <= 1'b0;
            case (st)
            S_IDLE: begin
                if (start) begin
                    cur_op <= op;
                    busy   <= 1'b1;
                    if (op == 2'd0) begin           // forward NTT
                        len <= 10'd128; start_i <= 0; kidx <= 9'd0; st <= S_NG;
                    end else if (op == 2'd1) begin  // inverse NTT
                        len <= 10'd1; start_i <= 0; kidx <= 9'd256; st <= S_IG;
                    end else begin                  // pointwise
                        idx <= 0; st <= S_PW;
                    end
                end
            end

            // ---------------- forward NTT ----------------
            S_NG: begin
                zeta_reg <= zeta_rom[kidx + 9'd1];
                kidx     <= kidx + 9'd1;
                j        <= start_i;
                st       <= S_NB;
            end
            S_NB: begin
                aj  = pa[j8];
                ajl = pa[jl8];
                mp  = zeta_reg * ajl;
                tt  = montred(mp);
                pa[j8]  <= aj + tt;
                pa[jl8] <= aj - tt;
                if (j == start_i + len - 10'd1) begin
                    if (start_i + (len << 1) >= 10'd256) begin
                        if (len == 10'd1) st <= S_DONE;
                        else begin len <= len >> 1; start_i <= 0; st <= S_NG; end
                    end else begin
                        start_i <= start_i + (len << 1); st <= S_NG;
                    end
                end else j <= j + 10'd1;
            end

            // ---------------- inverse NTT ----------------
            S_IG: begin
                zeta_reg <= -zeta_rom[kidx - 9'd1];
                kidx     <= kidx - 9'd1;
                j        <= start_i;
                st       <= S_IB;
            end
            S_IB: begin
                aj    = pa[j8];
                ajl   = pa[jl8];
                ssum  = aj + ajl;
                sdiff = aj - ajl;
                mp    = zeta_reg * sdiff;
                pa[j8]  <= ssum;
                pa[jl8] <= montred(mp);
                if (j == start_i + len - 10'd1) begin
                    if (start_i + (len << 1) >= 10'd256) begin
                        if (len == 10'd128) begin idx <= 0; st <= S_SCALE; end
                        else begin len <= len << 1; start_i <= 0; st <= S_IG; end
                    end else begin
                        start_i <= start_i + (len << 1); st <= S_IG;
                    end
                end else j <= j + 10'd1;
            end
            S_SCALE: begin
                mp = FSC * pa[idx[7:0]];
                pa[idx[7:0]] <= montred(mp);
                if (idx == 9'd255) st <= S_DONE;
                else idx <= idx + 9'd1;
            end

            // ---------------- pointwise ----------------
            S_PW: begin
                mp = pa[idx[7:0]] * pb[idx[7:0]];
                pa[idx[7:0]] <= montred(mp);
                if (idx == 9'd255) st <= S_DONE;
                else idx <= idx + 9'd1;
            end

            S_DONE: begin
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
