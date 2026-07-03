// ============================================================================
// mldsa_keygen.v  -  ML-DSA (FIPS 204) KeyGen controller (full, all param sets).
// Front end : H(xi||k||l)->rho||rho'||K ; sample s1(l),s2(k).
// Back end  : s1hat=NTT(s1); t=A*s1+s2; (t1,t0)=Power2Round(t);
//             pk=rho||pack_t1(t1); tr=H(pk);
//             sk=rho||K||tr||pack_eta(s1)||pack_eta(s2)||pack_t0(t0).
// Reuses verified blocks: shake, mldsa_sample, mldsa_ntt, mldsa_round, mldsa_pack.
//
// polyvec svec[poly*256+coeff], non-overlapping for k<=8, l<=7:
//   s1   : 0 .. l-1        s2 : l .. l+k-1     (front end, contiguous)
//   s1hat: 16 .. 16+l-1    acc: 23
//   t    : 24 .. 24+k-1    t1 : 32 .. 32+k-1   t0 : 40 .. 40+k-1
// ============================================================================
`default_nettype none

module mldsa_keygen (
    input  wire        clk, rst_n, start,
    input  wire [3:0]  kk, ll,
    input  wire        eta4,
    output reg         busy, done,
    input  wire        xi_we, input wire [4:0] xi_waddr, input wire [7:0] xi_wdata,
    input  wire [6:0]  e_raddr,  output reg [7:0] e_rdata,
    input  wire [5:0]  sv_praddr, input wire [7:0] sv_caddr, output reg signed [31:0] sv_rdata,
    input  wire [11:0] pk_raddr, output reg [7:0] pk_rdata,
    input  wire [12:0] sk_raddr, output reg [7:0] sk_rdata,
    output reg  [12:0] pk_len, sk_len
);
    localparam Q = 32'sd8380417;

    reg [7:0]  xibuf [0:31];
    reg [7:0]  sdmem [0:127];
    reg signed [31:0] svec [0:16383];   // 64 polys
    reg [7:0]  pkbuf [0:2591];
    reg [7:0]  skbuf [0:4895];
    reg [7:0]  trbuf [0:63];

    always @(posedge clk) begin
        if (xi_we) xibuf[xi_waddr] <= xi_wdata;
        e_rdata  <= sdmem[e_raddr];
        sv_rdata <= svec[{sv_praddr, sv_caddr}];
        pk_rdata <= pkbuf[pk_raddr];
        sk_rdata <= skbuf[sk_raddr];
    end

    // SHAKE (seed expand + tr)
    reg sh_start, sh_mode256; reg [15:0] sh_msglen, sh_outlen;
    wire sh_busy, sh_done;
    reg sh_we; reg [11:0] sh_waddr; reg [7:0] sh_wdata;
    reg [11:0] sh_oraddr; wire [7:0] sh_ordata;
    shake #(.MSG_MAX(2592), .OUT_MAX(256), .AW(12)) u_shake (
        .clk(clk), .rst_n(rst_n), .mode256(sh_mode256),
        .msg_len(sh_msglen), .out_len(sh_outlen), .start(sh_start),
        .busy(sh_busy), .done(sh_done),
        .msg_we(sh_we), .msg_waddr(sh_waddr), .msg_wdata(sh_wdata),
        .out_raddr(sh_oraddr), .out_rdata(sh_ordata));

    // sampler
    reg sm_start; reg [1:0] sm_mode; reg [15:0] sm_inlen; wire sm_busy, sm_done;
    reg sm_we; reg [11:0] sm_waddr; reg [7:0] sm_wdata;
    reg [7:0] sm_craddr; wire signed [31:0] sm_crdata;
    mldsa_sample u_sample (
        .clk(clk), .rst_n(rst_n), .start(sm_start), .mode(sm_mode),
        .eta4(eta4), .g1_20(1'b0), .tau(8'd0),
        .in_we(sm_we), .in_waddr(sm_waddr), .in_wdata(sm_wdata), .in_len(sm_inlen),
        .c_raddr(sm_craddr), .c_rdata(sm_crdata), .busy(sm_busy), .done(sm_done));

    // NTT
    reg nt_start; reg [1:0] nt_op; wire nt_busy, nt_done;
    reg nt_awe; reg [7:0] nt_awaddr; reg signed [31:0] nt_awdata;
    reg [7:0] nt_araddr; wire signed [31:0] nt_ardata;
    reg nt_bwe; reg [7:0] nt_bwaddr; reg signed [31:0] nt_bwdata;
    mldsa_ntt u_ntt (
        .clk(clk), .rst_n(rst_n), .start(nt_start), .op(nt_op),
        .busy(nt_busy), .done(nt_done),
        .a_we(nt_awe), .a_waddr(nt_awaddr), .a_wdata(nt_awdata),
        .a_raddr(nt_araddr), .a_rdata(nt_ardata),
        .b_we(nt_bwe), .b_waddr(nt_bwaddr), .b_wdata(nt_bwdata));

    // round (power2round)
    reg rd_start; wire rd_busy, rd_done;
    reg rd_awe; reg [7:0] rd_awaddr; reg signed [31:0] rd_awdata;
    reg [7:0] rd_araddr; wire signed [31:0] rd_ardata;
    reg [7:0] rd_braddr; wire signed [31:0] rd_brdata;
    mldsa_round u_round (
        .clk(clk), .rst_n(rst_n), .start(rd_start), .op(2'd0), .g2_32(1'b0),
        .busy(rd_busy), .done(rd_done),
        .a_we(rd_awe), .a_waddr(rd_awaddr), .a_wdata(rd_awdata),
        .a_raddr(rd_araddr), .a_rdata(rd_ardata),
        .b_we(1'b0), .b_waddr(8'd0), .b_wdata(32'sd0),
        .b_raddr(rd_braddr), .b_rdata(rd_brdata));

    // pack
    reg pk_start; reg [2:0] pk_ptype; wire pk_busy, pk_pdone; wire [15:0] pk_nbytes;
    reg pk_pwe; reg [7:0] pk_pwaddr; reg signed [31:0] pk_pwdata;
    reg [9:0] pk_braddr; wire [7:0] pk_brdata;
    mldsa_pack u_pack (
        .clk(clk), .rst_n(rst_n), .start(pk_start), .dir(1'b0), .ptype(pk_ptype),
        .eta4(eta4), .g1_20(1'b0), .g2_32(1'b0),
        .busy(pk_busy), .done(pk_pdone), .nbytes(pk_nbytes),
        .p_we(pk_pwe), .p_waddr(pk_pwaddr), .p_wdata(pk_pwdata),
        .p_raddr(8'd0), .p_rdata(),
        .b_we(1'b0), .b_waddr(10'd0), .b_wdata(8'd0),
        .b_raddr(pk_braddr), .b_rdata(pk_brdata));

    // counters
    reg [11:0] a; reg [8:0] cc; wire [8:0] ccm2 = cc - 9'd2; wire [11:0] am2 = a - 12'd2;
    reg [5:0] p, j;
    reg [12:0] pkoff, skoff; reg [1:0] sksec;
    wire [5:0] np_eta   = {2'd0,kk} + {2'd0,ll};
    wire [5:0] s1hat_poly = 6'd16 + j;
    wire [5:0] s2_poly    = {2'd0,ll} + p;
    wire [5:0] t_poly     = 6'd24 + p;
    wire [5:0] t1_poly    = 6'd32 + p;
    wire [5:0] t0_poly    = 6'd40 + p;

    reg [7:0] aibyte;
    always @(*) begin
        if (a < 12'd32)       aibyte = sdmem[a[6:0]];
        else if (a == 12'd32) aibyte = {2'd0, j};   // column
        else                  aibyte = {2'd0, p};   // row
    end
    reg [7:0] inbyte;
    always @(*) begin
        if (a < 12'd64)       inbyte = sdmem[32 + a[6:0]];
        else if (a == 12'd64) inbyte = {2'd0, p};
        else                  inbyte = 8'd0;
    end

    function signed [31:0] canon; input signed [31:0] v;
        begin canon = (v < 0) ? v + Q : v; end
    endfunction

    localparam [5:0]
      S_IDLE=0,S_SWR=1,S_SGO=2,S_SWAIT=3,S_SCPA=4,
      S_PWR=5,S_PGO=6,S_PWAIT=7,S_PCPA=8,S_PNEXT=9,
      BN_LOAD=10,BN_GO=11,BN_WAIT=12,BN_READ=13,BN_NEXT=14,
      MM_AWR=15,MM_AGO=16,MM_AWAIT=17,MM_ASTR=18,MM_BLD=19,
      MM_PWGO=20,MM_PWWT=21,MM_ACC=22,MM_JNEXT=23,
      MM_ILD=24,MM_IGO=25,MM_IWT=26,MM_TRD=27,MM_INEXT=28,
      PR_LOAD=29,PR_GO=30,PR_WAIT=31,PR_READ=32,PR_NEXT=33,
      KPK_LOAD=34,KPK_GO=35,KPK_WAIT=36,KPK_CP=37,KPK_NEXT=38,KPK_RHO=39,
      TR_WR=40,TR_GO=41,TR_WAIT=42,TR_CP=43,
      KSK_HDR=44,KSK_LOAD=45,KSK_GO=46,KSK_WAIT=47,KSK_CP=48,KSK_NEXT=49,
      BK_DONE=50;
    reg [5:0] st;

    reg [5:0] sksrc; reg [2:0] skpt; reg [5:0] skcnt;
    always @(*) begin
        case (sksec)
          2'd0: begin sksrc = 6'd0 + j;         skpt=3'd2; skcnt={2'd0,ll}; end // s1 eta
          2'd1: begin sksrc = {2'd0,ll} + j;    skpt=3'd2; skcnt={2'd0,kk}; end // s2 eta
          default: begin sksrc = 6'd40 + j;     skpt=3'd1; skcnt={2'd0,kk}; end // t0
        endcase
    end

    always @(posedge clk) begin
        if (!rst_n) begin
            st<=S_IDLE; busy<=0; done<=0;
            sh_start<=0; sm_start<=0; nt_start<=0; rd_start<=0; pk_start<=0;
            sh_we<=0; sm_we<=0; nt_awe<=0; nt_bwe<=0; rd_awe<=0; pk_pwe<=0;
        end else begin
            done<=0; sh_start<=0; sm_start<=0; nt_start<=0; rd_start<=0; pk_start<=0;
            sh_we<=0; sm_we<=0; nt_awe<=0; nt_bwe<=0; rd_awe<=0; pk_pwe<=0;
            case (st)
            S_IDLE: if (start) begin busy<=1; a<=0; st<=S_SWR; end

            S_SWR: begin
                sh_we<=1; sh_waddr<=a;
                sh_wdata<=(a<12'd32)?xibuf[a[4:0]]:(a==12'd32)?{4'd0,kk}:{4'd0,ll};
                if (a==12'd33) begin a<=0; st<=S_SGO; end else a<=a+12'd1;
            end
            S_SGO: begin sh_mode256<=1; sh_msglen<=16'd34; sh_outlen<=16'd128;
                         sh_start<=1; st<=S_SWAIT; end
            S_SWAIT: if (sh_done) begin a<=0; st<=S_SCPA; end
            S_SCPA: begin
                sh_oraddr<=a;
                if (a>=12'd2) sdmem[am2[6:0]]<=sh_ordata;
                if (a==12'd129) begin p<=0; a<=0; st<=S_PWR; end else a<=a+12'd1;
            end

            S_PWR: begin
                sm_we<=1; sm_waddr<=a; sm_wdata<=inbyte;
                if (a==12'd65) st<=S_PGO; else a<=a+12'd1;
            end
            S_PGO: begin sm_mode<=2'd1; sm_inlen<=16'd66; sm_start<=1; st<=S_PWAIT; end
            S_PWAIT: if (sm_done) begin cc<=0; st<=S_PCPA; end
            S_PCPA: begin
                sm_craddr<=cc[7:0];
                if (cc>=9'd2) svec[{p,ccm2[7:0]}]<=sm_crdata;
                if (cc==9'd257) st<=S_PNEXT; else cc<=cc+9'd1;
            end
            S_PNEXT: if (p==np_eta-6'd1) begin j<=0; cc<=0; st<=BN_LOAD; end
                     else begin p<=p+6'd1; a<=0; st<=S_PWR; end

            // s1hat = NTT(s1)
            BN_LOAD: begin
                nt_awe<=1; nt_awaddr<=cc[7:0]; nt_awdata<=svec[{j,cc[7:0]}];
                if (cc==9'd255) begin cc<=0; st<=BN_GO; end else cc<=cc+9'd1;
            end
            BN_GO: begin nt_op<=2'd0; nt_start<=1; st<=BN_WAIT; end
            BN_WAIT: if (nt_done) begin cc<=0; st<=BN_READ; end
            BN_READ: begin
                nt_araddr<=cc[7:0];
                if (cc>=9'd2) svec[{s1hat_poly,ccm2[7:0]}]<=nt_ardata;
                if (cc==9'd257) st<=BN_NEXT; else cc<=cc+9'd1;
            end
            BN_NEXT: if (j==ll-6'd1) begin p<=0; j<=0; a<=0; st<=MM_AWR; end
                     else begin j<=j+6'd1; cc<=0; st<=BN_LOAD; end

            // t = A*s1 + s2
            MM_AWR: begin
                sm_we<=1; sm_waddr<=a; sm_wdata<=aibyte;
                if (a==12'd33) st<=MM_AGO; else a<=a+12'd1;
            end
            MM_AGO: begin sm_mode<=2'd0; sm_inlen<=16'd34; sm_start<=1; st<=MM_AWAIT; end
            MM_AWAIT: if (sm_done) begin cc<=0; st<=MM_ASTR; end
            MM_ASTR: begin
                sm_craddr<=cc[7:0];
                if (cc>=9'd2) begin nt_awe<=1; nt_awaddr<=ccm2[7:0]; nt_awdata<=sm_crdata; end
                if (cc==9'd257) begin cc<=0; st<=MM_BLD; end else cc<=cc+9'd1;
            end
            MM_BLD: begin
                nt_bwe<=1; nt_bwaddr<=cc[7:0]; nt_bwdata<=svec[{s1hat_poly,cc[7:0]}];
                if (cc==9'd255) begin cc<=0; st<=MM_PWGO; end else cc<=cc+9'd1;
            end
            MM_PWGO: begin nt_op<=2'd2; nt_start<=1; st<=MM_PWWT; end
            MM_PWWT: if (nt_done) begin cc<=0; st<=MM_ACC; end
            MM_ACC: begin
                nt_araddr<=cc[7:0];
                if (cc>=9'd2) begin : accblk
                    reg signed [31:0] pr, s;
                    pr = nt_ardata;
                    if (j==0) svec[{6'd23,ccm2[7:0]}] <= canon(pr);
                    else begin
                        s = svec[{6'd23,ccm2[7:0]}] + pr;
                        if (s>=Q) s=s-Q; if (s<0) s=s+Q;
                        svec[{6'd23,ccm2[7:0]}] <= s;
                    end
                end
                if (cc==9'd257) st<=MM_JNEXT; else cc<=cc+9'd1;
            end
            MM_JNEXT: if (j==ll-6'd1) begin cc<=0; st<=MM_ILD; end
                      else begin j<=j+6'd1; a<=0; st<=MM_AWR; end
            MM_ILD: begin
                nt_awe<=1; nt_awaddr<=cc[7:0]; nt_awdata<=svec[{6'd23,cc[7:0]}];
                if (cc==9'd255) begin cc<=0; st<=MM_IGO; end else cc<=cc+9'd1;
            end
            MM_IGO: begin nt_op<=2'd1; nt_start<=1; st<=MM_IWT; end
            MM_IWT: if (nt_done) begin cc<=0; st<=MM_TRD; end
            MM_TRD: begin
                nt_araddr<=cc[7:0];
                if (cc>=9'd2) begin : trdblk
                    reg signed [31:0] r;
                    r = canon(nt_ardata) + svec[{s2_poly,ccm2[7:0]}];
                    if (r>=Q) r=r-Q; if (r<0) r=r+Q;
                    svec[{t_poly,ccm2[7:0]}] <= r;
                end
                if (cc==9'd257) st<=MM_INEXT; else cc<=cc+9'd1;
            end
            MM_INEXT: if (p==kk-6'd1) begin p<=0; cc<=0; st<=PR_LOAD; end
                      else begin p<=p+6'd1; j<=0; a<=0; cc<=0; st<=MM_AWR; end

            // (t1,t0) = Power2Round(t)
            PR_LOAD: begin
                rd_awe<=1; rd_awaddr<=cc[7:0]; rd_awdata<=svec[{t_poly,cc[7:0]}];
                if (cc==9'd255) begin cc<=0; st<=PR_GO; end else cc<=cc+9'd1;
            end
            PR_GO: begin rd_start<=1; st<=PR_WAIT; end
            PR_WAIT: if (rd_done) begin cc<=0; st<=PR_READ; end
            PR_READ: begin
                rd_araddr<=cc[7:0]; rd_braddr<=cc[7:0];
                if (cc>=9'd2) begin
                    svec[{t1_poly,ccm2[7:0]}]<=rd_ardata;
                    svec[{t0_poly,ccm2[7:0]}]<=rd_brdata;
                end
                if (cc==9'd257) st<=PR_NEXT; else cc<=cc+9'd1;
            end
            PR_NEXT: if (p==kk-6'd1) begin p<=0; pkoff<=13'd32; cc<=0; st<=KPK_LOAD; end
                     else begin p<=p+6'd1; cc<=0; st<=PR_LOAD; end

            // pk = rho || pack_t1(t1)
            KPK_LOAD: begin
                pk_pwe<=1; pk_pwaddr<=cc[7:0]; pk_pwdata<=svec[{t1_poly,cc[7:0]}];
                if (cc==9'd255) begin cc<=0; st<=KPK_GO; end else cc<=cc+9'd1;
            end
            KPK_GO: begin pk_ptype<=3'd0; pk_start<=1; st<=KPK_WAIT; end
            KPK_WAIT: if (pk_pdone) begin a<=0; st<=KPK_CP; end
            KPK_CP: begin
                pk_braddr<=a[9:0];
                if (a>=12'd2) pkbuf[pkoff+am2]<=pk_brdata;
                if (a==pk_nbytes[11:0]+12'd1) begin pkoff<=pkoff+pk_nbytes[12:0]; st<=KPK_NEXT; end
                else a<=a+12'd1;
            end
            KPK_NEXT: if (p==kk-6'd1) begin a<=0; st<=KPK_RHO; end
                      else begin p<=p+6'd1; cc<=0; st<=KPK_LOAD; end
            KPK_RHO: begin
                if (a<12'd32) begin pkbuf[a[5:0]]<=sdmem[a[6:0]]; a<=a+12'd1; end
                else begin pk_len<=pkoff; a<=0; st<=TR_WR; end
            end

            // tr = H(pk)
            TR_WR: begin
                sh_we<=1; sh_waddr<=a; sh_wdata<=pkbuf[a];
                if (a==pk_len-13'd1) st<=TR_GO; else a<=a+12'd1;
            end
            TR_GO: begin sh_mode256<=1; sh_msglen<={3'd0,pk_len}; sh_outlen<=16'd64;
                         sh_start<=1; st<=TR_WAIT; end
            TR_WAIT: if (sh_done) begin a<=0; st<=TR_CP; end
            TR_CP: begin
                sh_oraddr<=a;
                if (a>=12'd2) trbuf[am2[5:0]]<=sh_ordata;
                if (a==12'd65) begin a<=0; st<=KSK_HDR; end else a<=a+12'd1;
            end

            // sk = rho||K||tr || pack_eta(s1) || pack_eta(s2) || pack_t0(t0)
            KSK_HDR: begin
                if (a<12'd32)      skbuf[a]<=sdmem[a[6:0]];
                else if (a<12'd64) skbuf[a]<=sdmem[a[6:0]+7'd64];
                else               skbuf[a]<=trbuf[a[6:0]-7'd64];
                if (a==12'd127) begin skoff<=13'd128; sksec<=0; j<=0; cc<=0; st<=KSK_LOAD; end
                else a<=a+12'd1;
            end
            KSK_LOAD: begin
                pk_pwe<=1; pk_pwaddr<=cc[7:0]; pk_pwdata<=svec[{sksrc,cc[7:0]}];
                if (cc==9'd255) begin cc<=0; st<=KSK_GO; end else cc<=cc+9'd1;
            end
            KSK_GO: begin pk_ptype<=skpt; pk_start<=1; st<=KSK_WAIT; end
            KSK_WAIT: if (pk_pdone) begin a<=0; st<=KSK_CP; end
            KSK_CP: begin
                pk_braddr<=a[9:0];
                if (a>=12'd2) skbuf[skoff+am2]<=pk_brdata;
                if (a==pk_nbytes[11:0]+12'd1) begin skoff<=skoff+pk_nbytes[12:0]; st<=KSK_NEXT; end
                else a<=a+12'd1;
            end
            KSK_NEXT: begin
                if (j==skcnt-6'd1) begin
                    if (sksec==2'd2) begin sk_len<=skoff; st<=BK_DONE; end
                    else begin sksec<=sksec+2'd1; j<=0; cc<=0; st<=KSK_LOAD; end
                end else begin j<=j+6'd1; cc<=0; st<=KSK_LOAD; end
            end
            BK_DONE: begin done<=1; busy<=0; st<=S_IDLE; end
            default: st<=S_IDLE;
            endcase
        end
    end
endmodule
`default_nettype wire
