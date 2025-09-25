;; CodeWatch - Intelligent Code Surveillance and Threat Analysis Platform
;; A decentralized code surveillance platform for Clarity smart contracts

;; Constants
(define-constant PLATFORM_ADMINISTRATOR tx-sender)
(define-constant ERR_UNAUTHORIZED_ACTION (err u500))
(define-constant ERR_ANALYSIS_NOT_FOUND (err u501))
(define-constant ERR_WATCHER_ALREADY_REGISTERED (err u502))
(define-constant ERR_INVALID_WATCHER (err u503))
(define-constant ERR_INSUFFICIENT_BALANCE (err u504))
(define-constant ERR_SYSTEM_OFFLINE (err u505))

;; Data Variables
(define-data-var analysis-id-counter uint u0)
(define-data-var surveillance-cost uint u2500000) ;; 2.5 STX in microSTX
(define-data-var platform-operational bool true)
(define-data-var total-surveillance-sessions uint u0)

;; Data Maps
(define-map threat-analyses
    { analysis-id: uint }
    {
        monitored-contract: principal,
        watcher-agent: principal,
        surveillance-timestamp: uint,
        risk-assessment: uint,
        threats-detected: uint,
        analysis-hash: (string-ascii 64),
        peer-validated: bool,
        severity-index: uint,
        analysis-category: (string-ascii 15)
    }
)

(define-map code-watchers
    { watcher-principal: principal }
    {
        reliability-score: uint,
        total-analyses: uint,
        validated-analyses: uint,
        watcher-enabled: bool,
        precision-rating: uint,
        specialization-area: (string-ascii 20)
    }
)

(define-map surveillance-tracking
    { monitored-contract: principal }
    {
        active-analysis-id: uint,
        surveillance-rounds: uint,
        best-risk-score: uint,
        recent-analysis-block: uint,
        total-threat-count: uint
    }
)

;; Authorization map for certified watchers
(define-map certified-watchers principal bool)

;; Watcher compensation tracking
(define-map watcher-compensation principal uint)

;; Analysis category statistics
(define-map category-metrics (string-ascii 15) uint)

;; Public Functions

;; Register as a code surveillance watcher
(define-public (register-watcher (specialization-area (string-ascii 20)))
    (let ((caller tx-sender))
        (asserts! (var-get platform-operational) ERR_SYSTEM_OFFLINE)
        (asserts! (is-none (map-get? code-watchers { watcher-principal: caller })) ERR_WATCHER_ALREADY_REGISTERED)
        (map-set code-watchers 
            { watcher-principal: caller }
            {
                reliability-score: u0,
                total-analyses: u0,
                validated-analyses: u0,
                watcher-enabled: true,
                precision-rating: u75,
                specialization-area: specialization-area
            }
        )
        (ok true)
    )
)

;; Submit a threat analysis report
(define-public (submit-analysis (monitored-contract principal) (risk-assessment uint) (threats-detected uint) (analysis-hash (string-ascii 64)) (severity-index uint) (analysis-category (string-ascii 15)))
    (let (
        (caller tx-sender)
        (new-analysis-id (+ (var-get analysis-id-counter) u1))
        (watcher-profile (unwrap! (map-get? code-watchers { watcher-principal: caller }) ERR_INVALID_WATCHER))
    )
        ;; Ensure platform is operational and watcher is enabled
        (asserts! (var-get platform-operational) ERR_SYSTEM_OFFLINE)
        (asserts! (get watcher-enabled watcher-profile) ERR_INVALID_WATCHER)
        
        ;; Process surveillance fee
        (try! (stx-transfer? (var-get surveillance-cost) caller PLATFORM_ADMINISTRATOR))
        
        ;; Create threat analysis record
        (map-set threat-analyses
            { analysis-id: new-analysis-id }
            {
                monitored-contract: monitored-contract,
                watcher-agent: caller,
                surveillance-timestamp: stacks-block-height,
                risk-assessment: risk-assessment,
                threats-detected: threats-detected,
                analysis-hash: analysis-hash,
                peer-validated: false,
                severity-index: severity-index,
                analysis-category: analysis-category
            }
        )
        
        ;; Update watcher profile statistics
        (map-set code-watchers
            { watcher-principal: caller }
            (merge watcher-profile { total-analyses: (+ (get total-analyses watcher-profile) u1) })
        )
        
        ;; Update surveillance tracking data
        (let ((tracking-data (default-to 
                { active-analysis-id: u0, surveillance-rounds: u0, best-risk-score: u100, recent-analysis-block: u0, total-threat-count: u0 }
                (map-get? surveillance-tracking { monitored-contract: monitored-contract })
            )))
            (map-set surveillance-tracking
                { monitored-contract: monitored-contract }
                {
                    active-analysis-id: new-analysis-id,
                    surveillance-rounds: (+ (get surveillance-rounds tracking-data) u1),
                    best-risk-score: (if (< risk-assessment (get best-risk-score tracking-data)) 
                                     risk-assessment 
                                     (get best-risk-score tracking-data)),
                    recent-analysis-block: stacks-block-height,
                    total-threat-count: (+ (get total-threat-count tracking-data) threats-detected)
                }
            )
        )
        
        ;; Track watcher compensation
        (let ((current-compensation (default-to u0 (map-get? watcher-compensation caller))))
            (map-set watcher-compensation caller (+ current-compensation (var-get surveillance-cost)))
        )
        
        ;; Update category statistics
        (let ((category-count (default-to u0 (map-get? category-metrics analysis-category))))
            (map-set category-metrics analysis-category (+ category-count u1))
        )
        
        ;; Update global counters
        (var-set analysis-id-counter new-analysis-id)
        (var-set total-surveillance-sessions (+ (var-get total-surveillance-sessions) u1))
        
        (ok new-analysis-id)
    )
)

;; Validate an analysis (only certified watchers can validate others' analyses)
(define-public (validate-analysis (analysis-id uint))
    (let (
        (caller tx-sender)
        (analysis-data (unwrap! (map-get? threat-analyses { analysis-id: analysis-id }) ERR_ANALYSIS_NOT_FOUND))
        (original-watcher (get watcher-agent analysis-data))
    )
        ;; Ensure caller is certified and not validating their own analysis
        (asserts! (default-to false (map-get? certified-watchers caller)) ERR_UNAUTHORIZED_ACTION)
        (asserts! (not (is-eq caller original-watcher)) ERR_UNAUTHORIZED_ACTION)
        
        ;; Mark analysis as peer-validated
        (map-set threat-analyses
            { analysis-id: analysis-id }
            (merge analysis-data { peer-validated: true })
        )
        
        ;; Update original watcher's reputation
        (let ((watcher-profile (unwrap! (map-get? code-watchers { watcher-principal: original-watcher }) ERR_ANALYSIS_NOT_FOUND)))
            (map-set code-watchers
                { watcher-principal: original-watcher }
                (merge watcher-profile { 
                    validated-analyses: (+ (get validated-analyses watcher-profile) u1),
                    reliability-score: (+ (get reliability-score watcher-profile) u30),
                    precision-rating: (if (> (+ (get precision-rating watcher-profile) u8) u100) 
                                      u100 
                                      (+ (get precision-rating watcher-profile) u8))
                })
            )
        )
        
        (ok true)
    )
)

;; Admin function to certify watchers
(define-public (certify-watcher (watcher principal))
    (begin
        (asserts! (is-eq tx-sender PLATFORM_ADMINISTRATOR) ERR_UNAUTHORIZED_ACTION)
        (map-set certified-watchers watcher true)
        (ok true)
    )
)

;; Admin function to modify surveillance cost
(define-public (modify-surveillance-cost (new-cost uint))
    (begin
        (asserts! (is-eq tx-sender PLATFORM_ADMINISTRATOR) ERR_UNAUTHORIZED_ACTION)
        (var-set surveillance-cost new-cost)
        (ok true)
    )
)

;; Admin function to toggle platform operational status
(define-public (toggle-operational-status)
    (begin
        (asserts! (is-eq tx-sender PLATFORM_ADMINISTRATOR) ERR_UNAUTHORIZED_ACTION)
        (var-set platform-operational (not (var-get platform-operational)))
        (ok (var-get platform-operational))
    )
)

;; Disable watcher account
(define-public (disable-watcher)
    (let (
        (caller tx-sender)
        (watcher-profile (unwrap! (map-get? code-watchers { watcher-principal: caller }) ERR_INVALID_WATCHER))
    )
        (map-set code-watchers
            { watcher-principal: caller }
            (merge watcher-profile { watcher-enabled: false })
        )
        (ok true)
    )
)

;; Enable watcher account
(define-public (enable-watcher)
    (let (
        (caller tx-sender)
        (watcher-profile (unwrap! (map-get? code-watchers { watcher-principal: caller }) ERR_INVALID_WATCHER))
    )
        (asserts! (var-get platform-operational) ERR_SYSTEM_OFFLINE)
        (map-set code-watchers
            { watcher-principal: caller }
            (merge watcher-profile { watcher-enabled: true })
        )
        (ok true)
    )
)

;; Enhance precision rating (self-improvement mechanism)
(define-public (enhance-precision (precision-boost uint))
    (let (
        (caller tx-sender)
        (watcher-profile (unwrap! (map-get? code-watchers { watcher-principal: caller }) ERR_INVALID_WATCHER))
    )
        (asserts! (<= precision-boost u15) ERR_UNAUTHORIZED_ACTION) ;; Max boost of 15 points
        (asserts! (<= (+ (get precision-rating watcher-profile) precision-boost) u100) ERR_UNAUTHORIZED_ACTION) ;; Max precision is 100
        (map-set code-watchers
            { watcher-principal: caller }
            (merge watcher-profile { precision-rating: (+ (get precision-rating watcher-profile) precision-boost) })
        )
        (ok true)
    )
)

;; Update specialization area
(define-public (update-specialization (new-specialization (string-ascii 20)))
    (let (
        (caller tx-sender)
        (watcher-profile (unwrap! (map-get? code-watchers { watcher-principal: caller }) ERR_INVALID_WATCHER))
    )
        (map-set code-watchers
            { watcher-principal: caller }
            (merge watcher-profile { specialization-area: new-specialization })
        )
        (ok true)
    )
)

;; Read-only Functions

;; Get threat analysis details
(define-read-only (get-threat-analysis (analysis-id uint))
    (map-get? threat-analyses { analysis-id: analysis-id })
)

;; Get watcher profile information
(define-read-only (get-watcher-profile (watcher-principal principal))
    (map-get? code-watchers { watcher-principal: watcher-principal })
)

;; Get surveillance tracking summary
(define-read-only (get-surveillance-summary (monitored-contract principal))
    (map-get? surveillance-tracking { monitored-contract: monitored-contract })
)

;; Get latest analysis for a contract
(define-read-only (get-latest-analysis (monitored-contract principal))
    (let ((tracking-data (map-get? surveillance-tracking { monitored-contract: monitored-contract })))
        (match tracking-data
            summary (map-get? threat-analyses { analysis-id: (get active-analysis-id summary) })
            none
        )
    )
)

;; Get current analysis counter
(define-read-only (get-analysis-counter)
    (var-get analysis-id-counter)
)

;; Get surveillance cost
(define-read-only (get-surveillance-cost)
    (var-get surveillance-cost)
)

;; Check if watcher is certified
(define-read-only (is-certified-watcher (watcher principal))
    (default-to false (map-get? certified-watchers watcher))
)

;; Get watcher compensation
(define-read-only (get-watcher-compensation (watcher principal))
    (default-to u0 (map-get? watcher-compensation watcher))
)

;; Check platform operational status
(define-read-only (is-platform-operational)
    (var-get platform-operational)
)

;; Get platform administrator
(define-read-only (get-platform-administrator)
    PLATFORM_ADMINISTRATOR
)

;; Get total surveillance sessions
(define-read-only (get-total-surveillance-sessions)
    (var-get total-surveillance-sessions)
)

;; Get category metrics
(define-read-only (get-category-metrics (category (string-ascii 15)))
    (default-to u0 (map-get? category-metrics category))
)

;; Calculate watcher success rate
(define-read-only (calculate-success-rate (watcher principal))
    (let ((watcher-profile (map-get? code-watchers { watcher-principal: watcher })))
        (match watcher-profile
            data (let ((total (get total-analyses data))
                      (validated (get validated-analyses data)))
                (if (> total u0)
                    (some (/ (* validated u100) total))
                    (some u0)
                ))
            none
        )
    )
)

;; Get watcher performance summary
(define-read-only (get-performance-summary (watcher principal))
    (let ((watcher-profile (map-get? code-watchers { watcher-principal: watcher })))
        (match watcher-profile
            data (some {
                watcher: watcher,
                reliability: (get reliability-score data),
                precision: (get precision-rating data),
                total-analyses: (get total-analyses data),
                validated-analyses: (get validated-analyses data),
                specialization: (get specialization-area data),
                enabled: (get watcher-enabled data)
            })
            none
        )
    )
)