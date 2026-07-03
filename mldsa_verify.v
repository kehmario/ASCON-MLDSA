// ============================================================================
// mldsa_verify.v  -  ML-DSA (FIPS 204) Verify_internal controller.
//   (rho,t1)=pkDecode ; (ctilde,z,h)=sigDecode ; tr=H(pk) ; mu=H(tr||M')
//   c=SampleInBall(ctilde) ; w'=invNTT(A*NTT(z) - NTT(c)*NTT(t1<<d))
//   w1'=UseHint(h,w') ; ctilde'=H(mu||w1Encode(w1'))
//   accept = ||z||<gamma1-beta && ctilde==ctilde' && hint valid
// Reuses shake, mldsa_sample, mldsa_ntt, mldsa_round, mldsa_pack.
// ============================================================================
`default_nettype none
module mldsa_verify (
    input  wire clk, rst_n, start,
    input  wire [3:0]  kk, ll,
    input  wire        eta4, g1_20, g2_32,
    input  wire [7:0]  tau, ctb, omega,
    input  wire [22:0] zbound,          // gamma1 - beta
    input  wire [12:0] msglen,
    output reg         busy, done, accept,
    output reg         norm_ok, hint_ok, ctilde_ok,
    // write ports
    input  wire        pk_we,  input wire [11:0] pk_waddr,  input wire [7:0] pk_wdata,
    input  wire        msg_we, input wire [12:0] msg_waddr, input wire [7:0] msg_wdata,
    input  wire        sig_we, input wire [12:0] sig_waddr, input wire [7:0] sig_wdata,
    // debug reads
    input  wire [5:0]  sv_praddr, input wire [7:0] sv_caddr, output reg signed [31:0] sv_rdata,
    input  wire [6:0]  mu_raddr,  output reg [7:0] mu_rdata,
    input  wire [6:0]  ct2_raddr, output reg [7:0] ct2_rdata
);
    localparam Q = 32'sd8380417, D = 13;

    reg [7:0] pkbuf [0:2591];
    reg [7:0] msgbuf[0:6143];
    reg [7:0] sigbuf[0:4895];
    reg signed [31:0] svec [0:16383];
    reg [7:0] w1buf [0:1023];
    reg [7:0] trbuf [0:63], mubuf[0:63], ctbuf[0:63], ct2buf[0:63];

    always @(posedge clk) begin
        if (pk_we)  pkbuf[pk_waddr]   <= pk_wdata;
        if (msg_we) msgbuf[msg_waddr] <= msg_wdata;
        if (sig_we) sigbuf[sig_waddr] <= sig_wdata;
        sv_rdata  <= svec[{sv_praddr, sv_caddr}];
        mu_rdata  <= mubuf[mu_raddr[5:0]];
        ct2_rdata <= ct2buf[ct2_raddr[5:0]];
    end

    // ---- sub-blocks ----
    reg sh_start, sh_mode256; reg [15:0] sh_msglen, sh_outlen;
    wire sh_busy, sh_done; reg sh_we; reg [12:0] sh_waddr; reg [7:0] sh_wdata;
    reg [12:0] sh_oraddr; wire [7:0] sh_ordata;
    shake #(.MSG_MAX(6144), .OUT_MAX(256), .AW(13)) u_shake (
        .clk(clk),.rst_n(rst_n),.mode256(sh_mode256),.msg_len(sh_msglen),.out_len(sh_outlen),
        .start(sh_start),.busy(sh_busy),.done(sh_done),
        .msg_we(sh_we),.msg_waddr(sh_waddr),.msg_wdata(sh_wdata),
        .out_raddr(sh_oraddr),.out_rdata(sh_ordata));

    reg sm_start; reg [1:0] sm_mode; reg [15:0] sm_inlen; wire sm_busy, sm_done;
    reg sm_we; reg [11:0] sm_waddr; reg [7:0] sm_wdata;
    reg [7:0] sm_craddr; wire signed [31:0] sm_crdata;
    mldsa_sample u_sample (
        .clk(clk),.rst_n(rst_n),.start(sm_start),.mode(sm_mode),
        .eta4(eta4),.g1_20(g1_20),.tau(tau),
        .in_we(sm_we),.in_waddr(sm_waddr),.in_wdata(sm_wdata),.in_len(sm_inlen),
        .c_raddr(sm_craddr),.c_rdata(sm_crdata),.busy(sm_busy),.done(sm_done));

    reg nt_start; reg [1:0] nt_op; wire nt_busy, nt_done;
    reg nt_awe; reg [7:0] nt_awaddr; reg signed [31:0] nt_awdata;
    reg [7:0] nt_araddr; wire signed [31:0] nt_ardata;
    reg nt_bwe; reg [7:0] nt_bwaddr; reg signed [31:0] nt_bwdata;
    mldsa_ntt u_ntt (
        .clk(clk),.rst_n(rst_n),.start(nt_start),.op(nt_op),.busy(nt_busy),.done(nt_done),
        .a_we(nt_awe),.a_waddr(nt_awaddr),.a_wdata(nt_awdata),.a_raddr(nt_araddr),.a_rdata(nt_ardata),
        .b_we(nt_bwe),.b_waddr(nt_bwaddr),.b_wdata(nt_bwdata));

    reg rd_start; reg [1:0] rd_op; wire rd_busy, rd_done;
    reg rd_awe; reg [7:0] rd_awaddr; reg signed [31:0] rd_awdata;
    reg [7:0] rd_araddr; wire signed [31:0] rd_ardata;
    reg rd_bwe; reg [7:0] rd_bwaddr; reg signed [31:0] rd_bwdata;
    mldsa_round u_round (
        .clk(clk),.rst_n(rst_n),.start(rd_start),.op(rd_op),.g2_32(g2_32),
        .busy(rd_busy),.done(rd_done),
        .a_we(rd_awe),.a_waddr(rd_awaddr),.a_wdata(rd_awdata),.a_raddr(rd_araddr),.a_rdata(rd_ardata),
        .b_we(rd_bwe),.b_waddr(rd_bwaddr),.b_wdata(rd_bwdata),.b_raddr(8'd0),.b_rdata());

    reg pk_start, pk_dir; reg [2:0] pk_ptype; wire pk_busy, pk_pdone; wire [15:0] pk_nbytes;
    reg pk_pwe; reg [7:0] pk_pwaddr; reg signed [31:0] pk_pwdata;
    reg [7:0] pk_praddr; wire signed [31:0] pk_prdata;
    reg pk_bwe; reg [9:0] pk_bwaddr; reg [7:0] pk_bwdata;
    reg [9:0] pk_braddr; wire [7:0] pk_brdata;
    mldsa_pack u_pack (
        .clk(clk),.rst_n(rst_n),.start(pk_start),.dir(pk_dir),.ptype(pk_ptype),
        .eta4(eta4),.g1_20(g1_20),.g2_32(g2_32),.busy(pk_busy),.done(pk_pdone),.nbytes(pk_nbytes),
        .p_we(pk_pwe),.p_waddr(pk_pwaddr),.p_wdata(pk_pwdata),.p_raddr(pk_praddr),.p_rdata(pk_prdata),
        .b_we(pk_bwe),.b_waddr(pk_bwaddr),.b_wdata(pk_bwdata),.b_raddr(pk_braddr),.b_rdata(pk_brdata));

    // ---- counters / geometry ----
    reg [12:0] a; reg [8:0] cc; wire [8:0] ccm2 = cc-9'd2; wire [12:0] am2 = a-13'd2;
    reg [5:0] p, j;
    reg [12:0] w1off;
    wire [12:0] zbytes  = g1_20 ? 13'd640 : 13'd576;
    reg  [12:0] hintbase, pklen;
    reg  [12:0] hidx; reg [7:0] prevpos; reg [5:0] hi; reg [12:0] firstidx;   // hint decode

    wire [5:0] t1_poly   = 6'd0  + p;
    wire [5:0] z_poly    = 6'd8  + j;
    wire [5:0] zhat_poly = 6'd16 + j;
    wire [5:0] h_poly    = 6'd32 + p;

    reg [7:0] aibyte;   // A sample input rho||j||i (rho = pk[0..31])
    always @(*) begin
        if (a < 13'd32)       aibyte = pkbuf[a[5:0]];
        else if (a == 13'd32) aibyte = {2'd0, j};
        else                  aibyte = {2'd0, p};
    end

    function signed [31:0] canon; input signed [31:0] v;
        begin canon = (v<0)? v+Q : v; end endfunction

    localparam [6:0]
      IDLE=0, TWR=1,TGO=2,TWT=3,TCP=4, UWR=5,UGO=6,UWT=7,UCP=8,
      DT_LD=9,DT_GO=10,DT_WT=11,DT_RD=12,DT_NX=13,
      DZ_LD=14,DZ_GO=15,DZ_WT=16,DZ_RD=17,DZ_NX=18,
      DH_CLR=19,DH_I=20,DH_W=21,DH_TAIL=22,
      SC_WR=23,SC_GO=24,SC_WT=25,SC_CP=26,
      NC_LD=27,NC_GO=28,NC_WT=29,NC_RD=30,
      NZ_LD=31,NZ_GO=32,NZ_WT=33,NZ_RD=34,NZ_NX=35,
      MM_AWR=36,MM_AGO=37,MM_AWT=38,MM_ASTR=39,MM_BLD=40,MM_PWGO=41,MM_PWWT=42,MM_ACC=43,MM_JNX=44,
      MT_LD=45,MT_GO=46,MT_WT=47,MT_BLD=48,MT_PWGO=49,MT_PWWT=50,MT_SUB=51,
      MI_LD=52,MI_GO=53,MI_WT=54,MI_RD=55,
      UH_LDA=56,UH_LDB=57,UH_GO=58,UH_WT=59,UH_RD=60,
      WP_LD=61,WP_GO=62,WP_WT=63,WP_CP=64,MM_INX=65,
      CT_WR=66,CT_GO=67,CT_WT=68,CT_CP=69, FIN=70;
    reg [6:0] st;

    always @(posedge clk) begin
        if (!rst_n) begin
            st<=IDLE; busy<=0; done<=0; accept<=0;
            sh_start<=0; sm_start<=0; nt_start<=0; rd_start<=0; pk_start<=0;
            sh_we<=0; sm_we<=0; nt_awe<=0; nt_bwe<=0; rd_awe<=0; rd_bwe<=0; pk_pwe<=0; pk_bwe<=0;
        end else begin
            done<=0; sh_start<=0; sm_start<=0; nt_start<=0; rd_start<=0; pk_start<=0;
            sh_we<=0; sm_we<=0; nt_awe<=0; nt_bwe<=0; rd_awe<=0; rd_bwe<=0; pk_pwe<=0; pk_bwe<=0;
            case (st)
            IDLE: if (start) begin
                busy<=1; norm_ok<=1; hint_ok<=1; ctilde_ok<=0;
                pklen  <= 13'd32 + {5'd0,kk}*13'd320;
                hintbase <= {5'd0,ctb} + {2'd0,ll}*zbytes;
                a<=0; st<=TWR;
            end

            // tr = H(pk)
            TWR: begin sh_we<=1; sh_waddr<=a; sh_wdata<=pkbuf[a[11:0]];
                       if (a==pklen-13'd1) st<=TGO; else a<=a+13'd1; end
            TGO: begin sh_mode256<=1; sh_msglen<={3'd0,pklen}; sh_outlen<=16'd64; sh_start<=1; st<=TWT; end
            TWT: if (sh_done) begin a<=0; st<=TCP; end
            TCP: begin sh_oraddr<=a; if (a>=13'd2) trbuf[am2[5:0]]<=sh_ordata;
                       if (a==13'd65) begin a<=0; st<=UWR; end else a<=a+13'd1; end

            // mu = H(tr || msg)
            UWR: begin sh_we<=1; sh_waddr<=a;
                       sh_wdata <= (a<13'd64)? trbuf[a[5:0]] : msgbuf[a-13'd64];
                       if (a==13'd64+msglen-13'd1) st<=UGO; else a<=a+13'd1; end
            UGO: begin sh_mode256<=1; sh_msglen<=13'd64+msglen; sh_outlen<=16'd64; sh_start<=1; st<=UWT; end
            UWT: if (sh_done) begin a<=0; st<=UCP; end
            UCP: begin sh_oraddr<=a; if (a>=13'd2) mubuf[am2[5:0]]<=sh_ordata;
                       if (a==13'd65) begin p<=0; st<=DT_LD; a<=0; cc<=0; end else a<=a+13'd1; end

            // ---- unpack t1 ----
            DT_LD: begin pk_bwe<=1; pk_bwaddr<=a[9:0]; pk_bwdata<=pkbuf[13'd32+{5'd0,p}*13'd320+a];
                         if (a==13'd319) begin a<=0; st<=DT_GO; end else a<=a+13'd1; end
            DT_GO: begin pk_dir<=1; pk_ptype<=3'd0; pk_start<=1; st<=DT_WT; end
            DT_WT: if (pk_pdone) begin cc<=0; st<=DT_RD; end
            DT_RD: begin pk_praddr<=cc[7:0];
                         if (cc>=9'd2) svec[{t1_poly,ccm2[7:0]}]<=pk_prdata;
                         if (cc==9'd257) st<=DT_NX; else cc<=cc+9'd1; end
            DT_NX: if (p==kk-6'd1) begin j<=0; a<=0; st<=DZ_LD; end
                   else begin p<=p+6'd1; a<=0; st<=DT_LD; end

            // ---- unpack z (+ norm check) ----
            DZ_LD: begin pk_bwe<=1; pk_bwaddr<=a[9:0];
                         pk_bwdata<=sigbuf[{5'd0,ctb}+{2'd0,j}*zbytes+a];
                         if (a==zbytes[9:0]-10'd1) begin a<=0; st<=DZ_GO; end else a<=a+13'd1; end
            DZ_GO: begin pk_dir<=1; pk_ptype<=3'd3; pk_start<=1; st<=DZ_WT; end
            DZ_WT: if (pk_pdone) begin cc<=0; st<=DZ_RD; end
            DZ_RD: begin pk_praddr<=cc[7:0];
                         if (cc>=9'd2) begin : znorm
                             reg signed [31:0] zv; reg [22:0] av;
                             zv = pk_prdata; svec[{z_poly,ccm2[7:0]}]<=zv;
                             av = zv[31]? (-zv) : zv;
                             if (av >= zbound) norm_ok<=0;
                         end
                         if (cc==9'd257) st<=DZ_NX; else cc<=cc+9'd1; end
            DZ_NX: if (j==ll-6'd1) begin p<=0; cc<=0; st<=DH_CLR; end
                   else begin j<=j+6'd1; a<=0; st<=DZ_LD; end

            // ---- hint decode ----
            DH_CLR: begin                         // clear h[0..k-1] to 0
                svec[{h_poly,cc[7:0]}]<=32'sd0;
                if (cc==9'd255) begin
                    if (p==kk-6'd1) begin hidx<=0; hi<=0; prevpos<=0; st<=DH_I; end
                    else begin p<=p+6'd1; cc<=0; end
                end else cc<=cc+9'd1;
            end
            DH_I: begin                            // start poly hi: read boundary y[omega+hi]
                if (hi=={2'd0,kk}) st<=DH_TAIL;
                else if (sigbuf[hintbase+{5'd0,omega}+{7'd0,hi}] < hidx ||
                         sigbuf[hintbase+{5'd0,omega}+{7'd0,hi}] > {5'd0,omega})
                     begin hint_ok<=0; st<=DH_TAIL; end
                else begin firstidx<=hidx; st<=DH_W; end
            end
            DH_W: begin
                if (hidx == {5'd0, sigbuf[hintbase+{5'd0,omega}+{7'd0,hi}]}) begin
                    hi<=hi+6'd1; st<=DH_I;
                end else begin : hw
                    reg [7:0] pos;
                    pos = sigbuf[hintbase+hidx];
                    if (hidx!=firstidx && prevpos>=pos) hint_ok<=0;   // strictly increasing
                    svec[{(6'd32+hi), pos}] <= 32'sd1;
                    prevpos <= pos; hidx <= hidx+13'd1;
                end
            end
            DH_TAIL: begin                          // remaining hint bytes must be 0
                if (hidx >= {5'd0,omega}) begin p<=0; a<=0; st<=SC_WR; end
                else begin
                    if (sigbuf[hintbase+hidx]!=8'd0) hint_ok<=0;
                    hidx<=hidx+13'd1;
                end
            end

            // ---- c = SampleInBall(ctilde) ----
            SC_WR: begin sm_we<=1; sm_waddr<=a[11:0]; sm_wdata<=sigbuf[a];
                         if (a=={5'd0,ctb}-13'd1) st<=SC_GO; else a<=a+13'd1; end
            SC_GO: begin sm_mode<=2'd3; sm_inlen<={5'd0,ctb}; sm_start<=1; st<=SC_WT; end
            SC_WT: if (sm_done) begin cc<=0; st<=SC_CP; end
            SC_CP: begin sm_craddr<=cc[7:0];
                         if (cc>=9'd2) svec[{6'd24,ccm2[7:0]}]<=sm_crdata;
                         if (cc==9'd257) begin cc<=0; st<=NC_LD; end else cc<=cc+9'd1; end

            // ---- chat = NTT(c) ----
            NC_LD: begin nt_awe<=1; nt_awaddr<=cc[7:0]; nt_awdata<=svec[{6'd24,cc[7:0]}];
                         if (cc==9'd255) begin cc<=0; st<=NC_GO; end else cc<=cc+9'd1; end
            NC_GO: begin nt_op<=2'd0; nt_start<=1; st<=NC_WT; end
            NC_WT: if (nt_done) begin cc<=0; st<=NC_RD; end
            NC_RD: begin nt_araddr<=cc[7:0];
                         if (cc>=9'd2) svec[{6'd25,ccm2[7:0]}]<=nt_ardata;
                         if (cc==9'd257) begin j<=0; cc<=0; st<=NZ_LD; end else cc<=cc+9'd1; end

            // ---- zhat[j] = NTT(z[j]) ----
            NZ_LD: begin nt_awe<=1; nt_awaddr<=cc[7:0]; nt_awdata<=svec[{z_poly,cc[7:0]}];
                         if (cc==9'd255) begin cc<=0; st<=NZ_GO; end else cc<=cc+9'd1; end
            NZ_GO: begin nt_op<=2'd0; nt_start<=1; st<=NZ_WT; end
            NZ_WT: if (nt_done) begin cc<=0; st<=NZ_RD; end
            NZ_RD: begin nt_araddr<=cc[7:0];
                         if (cc>=9'd2) svec[{zhat_poly,ccm2[7:0]}]<=nt_ardata;
                         if (cc==9'd257) st<=NZ_NX; else cc<=cc+9'd1; end
            NZ_NX: if (j==ll-6'd1) begin p<=0; j<=0; a<=0; w1off<=0; st<=MM_AWR; end
                   else begin j<=j+6'd1; cc<=0; st<=NZ_LD; end

            // ---- per row i: acc = sum_j A[i][j] o zhat[j] ----
            MM_AWR: begin sm_we<=1; sm_waddr<=a[11:0]; sm_wdata<=aibyte;
                          if (a==13'd33) st<=MM_AGO; else a<=a+13'd1; end
            MM_AGO: begin sm_mode<=2'd0; sm_inlen<=16'd34; sm_start<=1; st<=MM_AWT; end
            MM_AWT: if (sm_done) begin cc<=0; st<=MM_ASTR; end
            MM_ASTR: begin sm_craddr<=cc[7:0];
                           if (cc>=9'd2) begin nt_awe<=1; nt_awaddr<=ccm2[7:0]; nt_awdata<=sm_crdata; end
                           if (cc==9'd257) begin cc<=0; st<=MM_BLD; end else cc<=cc+9'd1; end
            MM_BLD: begin nt_bwe<=1; nt_bwaddr<=cc[7:0]; nt_bwdata<=svec[{zhat_poly,cc[7:0]}];
                          if (cc==9'd255) begin cc<=0; st<=MM_PWGO; end else cc<=cc+9'd1; end
            MM_PWGO: begin nt_op<=2'd2; nt_start<=1; st<=MM_PWWT; end
            MM_PWWT: if (nt_done) begin cc<=0; st<=MM_ACC; end
            MM_ACC: begin nt_araddr<=cc[7:0];
                          if (cc>=9'd2) begin : accb
                              reg signed [31:0] pr,s;
                              pr=nt_ardata;
                              if (j==0) svec[{6'd27,ccm2[7:0]}]<=canon(pr);
                              else begin s=svec[{6'd27,ccm2[7:0]}]+pr;
                                         if(s>=Q)s=s-Q; if(s<0)s=s+Q; svec[{6'd27,ccm2[7:0]}]<=s; end
                          end
                          if (cc==9'd257) st<=MM_JNX; else cc<=cc+9'd1; end
            MM_JNX: if (j==ll-6'd1) begin cc<=0; st<=MT_LD; end
                    else begin j<=j+6'd1; a<=0; st<=MM_AWR; end

            // ---- t1hat = NTT(t1[i]<<D); acc -= chat o t1hat ----
            MT_LD: begin nt_awe<=1; nt_awaddr<=cc[7:0]; nt_awdata<=svec[{t1_poly,cc[7:0]}]<<D;
                         if (cc==9'd255) begin cc<=0; st<=MT_GO; end else cc<=cc+9'd1; end
            MT_GO: begin nt_op<=2'd0; nt_start<=1; st<=MT_WT; end
            MT_WT: if (nt_done) begin cc<=0; st<=MT_BLD; end
            MT_BLD: begin nt_bwe<=1; nt_bwaddr<=cc[7:0]; nt_bwdata<=svec[{6'd25,cc[7:0]}]; // chat
                          if (cc==9'd255) begin cc<=0; st<=MT_PWGO; end else cc<=cc+9'd1; end
            MT_PWGO: begin nt_op<=2'd2; nt_start<=1; st<=MT_PWWT; end
            MT_PWWT: if (nt_done) begin cc<=0; st<=MT_SUB; end
            MT_SUB: begin nt_araddr<=cc[7:0];
                          if (cc>=9'd2) begin : subb
                              reg signed [31:0] pr,s;
                              pr=nt_ardata; s=svec[{6'd27,ccm2[7:0]}]-pr;
                              if(s>=Q)s=s-Q; if(s<0)s=s+Q; svec[{6'd27,ccm2[7:0]}]<=s;
                          end
                          if (cc==9'd257) begin cc<=0; st<=MI_LD; end else cc<=cc+9'd1; end

            // ---- wapprox = invNTT(acc) ----
            MI_LD: begin nt_awe<=1; nt_awaddr<=cc[7:0]; nt_awdata<=svec[{6'd27,cc[7:0]}];
                         if (cc==9'd255) begin cc<=0; st<=MI_GO; end else cc<=cc+9'd1; end
            MI_GO: begin nt_op<=2'd1; nt_start<=1; st<=MI_WT; end
            MI_WT: if (nt_done) begin cc<=0; st<=MI_RD; end
            MI_RD: begin nt_araddr<=cc[7:0];
                         if (cc>=9'd2) svec[{6'd28,ccm2[7:0]}]<=nt_ardata;
                         if (cc==9'd257) begin cc<=0; st<=UH_LDA; end else cc<=cc+9'd1; end

            // ---- w1 = UseHint(h[i], wapprox) ----
            UH_LDA: begin rd_awe<=1; rd_awaddr<=cc[7:0]; rd_awdata<=svec[{h_poly,cc[7:0]}];
                          if (cc==9'd255) begin cc<=0; st<=UH_LDB; end else cc<=cc+9'd1; end
            UH_LDB: begin rd_bwe<=1; rd_bwaddr<=cc[7:0]; rd_bwdata<=svec[{6'd28,cc[7:0]}];
                          if (cc==9'd255) begin cc<=0; st<=UH_GO; end else cc<=cc+9'd1; end
            UH_GO: begin rd_op<=2'd3; rd_start<=1; st<=UH_WT; end
            UH_WT: if (rd_done) begin cc<=0; st<=UH_RD; end
            UH_RD: begin rd_araddr<=cc[7:0];
                         if (cc>=9'd2) svec[{6'd29,ccm2[7:0]}]<=rd_ardata;
                         if (cc==9'd257) begin cc<=0; st<=WP_LD; end else cc<=cc+9'd1; end

            // ---- pack w1[i] into w1buf ----
            WP_LD: begin pk_pwe<=1; pk_pwaddr<=cc[7:0]; pk_pwdata<=svec[{6'd29,cc[7:0]}];
                         if (cc==9'd255) begin cc<=0; st<=WP_GO; end else cc<=cc+9'd1; end
            WP_GO: begin pk_dir<=0; pk_ptype<=3'd4; pk_start<=1; st<=WP_WT; end
            WP_WT: if (pk_pdone) begin a<=0; st<=WP_CP; end
            WP_CP: begin pk_braddr<=a[9:0];
                         if (a>=13'd2) w1buf[w1off+am2]<=pk_brdata;
                         if (a==pk_nbytes[12:0]+13'd1) begin w1off<=w1off+pk_nbytes[12:0]; st<=MM_INX; end
                         else a<=a+13'd1; end
            MM_INX: if (p==kk-6'd1) begin a<=0; st<=CT_WR; end
                    else begin p<=p+6'd1; j<=0; cc<=0; a<=0; st<=MM_AWR; end

            // ---- ctilde' = H(mu || w1Encode) ----
            CT_WR: begin sh_we<=1; sh_waddr<=a;
                         sh_wdata<=(a<13'd64)? mubuf[a[5:0]] : w1buf[a-13'd64];
                         if (a==13'd64+w1off-13'd1) st<=CT_GO; else a<=a+13'd1; end
            CT_GO: begin sh_mode256<=1; sh_msglen<=13'd64+w1off; sh_outlen<={8'd0,ctb}; sh_start<=1; st<=CT_WT; end
            CT_WT: if (sh_done) begin a<=0; st<=CT_CP; end
            CT_CP: begin sh_oraddr<=a; if (a>=13'd2) ct2buf[am2[5:0]]<=sh_ordata;
                         if (a=={5'd0,ctb}+13'd1) begin a<=0; ctilde_ok<=1; st<=FIN; end else a<=a+13'd1; end

            FIN: begin : finblk
                reg ok; integer m;
                ok = 1;
                for (m=0; m<64; m=m+1)
                    if (m<{25'd0,ctb} && ct2buf[m]!==sigbuf[m]) ok=0;
                accept  <= norm_ok & hint_ok & ok;
                ctilde_ok <= ok;
                done<=1; busy<=0; st<=IDLE;
            end
            default: st<=IDLE;
            endcase
        end
    end

endmodule
`default_nettype wire
