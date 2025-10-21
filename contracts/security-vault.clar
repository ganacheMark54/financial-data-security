;; Financial Data Security Vault Contract
;; Access control, breach detection, and incident response management

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-not-authorized (err u100))
(define-constant err-not-found (err u101))
(define-constant err-access-denied (err u102))
(define-constant err-invalid-permissions (err u103))
(define-constant err-breach-active (err u104))

;; Data Variables
(define-data-var next-user-id uint u1)
(define-data-var next-incident-id uint u1)
(define-data-var security-level uint u3)
(define-data-var breach-detected bool false)
(define-data-var next-log-id uint u1)

;; Data Maps
(define-map security-admins principal bool)
(define-map user-accounts {user-id: uint} {
  principal-id: principal,
  access-level: uint,
  permissions: (list 5 (string-ascii 20)),
  created-at: uint,
  last-login: uint,
  status: (string-ascii 20)
})
(define-map access-logs {log-id: uint} {
  user-id: uint,
  resource: (string-ascii 50),
  action: (string-ascii 30),
  timestamp: uint,
  success: bool
})
(define-map security-incidents {incident-id: uint} {
  incident-type: (string-ascii 30),
  severity: uint,
  description: (string-ascii 200),
  detected-at: uint,
  resolved: bool
})

;; Read-only functions
(define-read-only (get-user-account (user-id uint))
  (map-get? user-accounts {user-id: user-id})
)

(define-read-only (get-access-log (log-id uint))
  (map-get? access-logs {log-id: log-id})
)

(define-read-only (get-security-incident (incident-id uint))
  (map-get? security-incidents {incident-id: incident-id})
)

(define-read-only (get-security-status)
  {
    security-level: (var-get security-level),
    breach-detected: (var-get breach-detected),
    total-users: (var-get next-user-id),
    total-incidents: (var-get next-incident-id)
  }
)

(define-read-only (is-security-admin (admin principal))
  (default-to false (map-get? security-admins admin))
)

;; Private functions
(define-private (is-authorized)
  (or (is-eq tx-sender contract-owner)
      (is-security-admin tx-sender))
)

(define-private (log-access-attempt (user-id uint) (resource (string-ascii 50)) (action (string-ascii 30)) (success bool))
  (let ((log-id (var-get next-log-id)))
    (map-set access-logs
             {log-id: log-id}
             {user-id: user-id, resource: resource, action: action, 
              timestamp: stacks-block-height, success: success})
    (var-set next-log-id (+ log-id u1))
    true
  )
)

;; Public functions
(define-public (add-security-admin (admin principal))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-not-authorized)
    (map-set security-admins admin true)
    (ok true)
  )
)

(define-public (create-user-account (principal-id principal) (access-level uint) 
                                   (permissions (list 5 (string-ascii 20))))
  (let ((user-id (var-get next-user-id)))
    (asserts! (is-authorized) err-not-authorized)
    (asserts! (<= access-level u5) err-invalid-permissions)
    (map-set user-accounts
             {user-id: user-id}
             {principal-id: principal-id, access-level: access-level, permissions: permissions, 
              created-at: stacks-block-height, last-login: u0, status: "active"})
    (var-set next-user-id (+ user-id u1))
    (ok user-id)
  )
)

(define-public (access-resource (user-id uint) (resource (string-ascii 50)))
  (let ((user-account (unwrap! (get-user-account user-id) err-not-found)))
    (asserts! (is-eq (get principal-id user-account) tx-sender) err-access-denied)
    (asserts! (is-eq (get status user-account) "active") err-access-denied)
    (asserts! (not (var-get breach-detected)) err-breach-active)
    (map-set user-accounts
             {user-id: user-id}
             (merge user-account {last-login: stacks-block-height}))
    (log-access-attempt user-id resource "access" true)
    (ok true)
  )
)

(define-public (create-security-incident (incident-type (string-ascii 30)) (severity uint) 
                                        (description (string-ascii 200)))
  (let ((incident-id (var-get next-incident-id)))
    (asserts! (is-authorized) err-not-authorized)
    (asserts! (<= severity u5) err-invalid-permissions)
    (map-set security-incidents
             {incident-id: incident-id}
             {incident-type: incident-type, severity: severity, description: description, 
              detected-at: stacks-block-height, resolved: false})
    (if (>= severity u4)
      (var-set breach-detected true)
      true
    )
    (var-set next-incident-id (+ incident-id u1))
    (ok incident-id)
  )
)

(define-public (resolve-incident (incident-id uint))
  (let ((incident (unwrap! (get-security-incident incident-id) err-not-found)))
    (asserts! (is-authorized) err-not-authorized)
    (map-set security-incidents
             {incident-id: incident-id}
             (merge incident {resolved: true}))
    (if (>= (get severity incident) u4)
      (var-set breach-detected false)
      true
    )
    (ok true)
  )
)

(define-public (update-security-level (new-level uint))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-not-authorized)
    (asserts! (<= new-level u5) err-invalid-permissions)
    (var-set security-level new-level)
    (ok true)
  )
)

(define-public (suspend-user (user-id uint))
  (let ((user-account (unwrap! (get-user-account user-id) err-not-found)))
    (asserts! (is-authorized) err-not-authorized)
    (map-set user-accounts
             {user-id: user-id}
             (merge user-account {status: "suspended"}))
    (ok true)
  )
)

