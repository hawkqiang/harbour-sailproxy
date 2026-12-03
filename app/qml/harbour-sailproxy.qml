import QtQuick 2.0
import QtMultimedia 5.0
import Amber.QrFilter 1.0
import Sailfish.Silica 1.0
import Sailfish.Pickers 1.0

ApplicationWindow {
    id: appWindow
    function verifyPages() {
        var components = [groupsPage, nodesPage, telemetryPage, yamlPicker, localProfilesPage, scanPage]
        for (var i = 0; i < components.length; ++i) {
            var page = components[i].createObject(appWindow)
            if (!page) return false
            page.destroy()
        }
        return true
    }
    Component {
        id: scanPage
        Page {
            id: scan
            property bool scanning: status === PageStatus.Active && !core.running && !core.updating
            onScanningChanged: { if (scanning) camera.start(); else { camera.stop(); qrFilter.clearResult() } }
            Component.onDestruction: { camera.stop(); qrFilter.clearResult() }
            SilicaFlickable {
                anchors.fill: parent
                contentHeight: column.height
                Column {
                    id: column
                    width: parent.width
                    PageHeader { title: qsTr("Scan subscription QR") }
                    Item {
                        width: parent.width
                        height: Math.min(Screen.height / 2, 360)
                        VideoOutput {
                            id: videoOutput
                            anchors.fill: parent
                            source: camera
                            filters: [qrFilter]
                        }
                        QrFilter {
                            id: qrFilter
                            onDecodeFinished: {
                                if (result.length > 0 && scan.scanning) {
                                    camera.stop()
                                    core.subscribe(result)
                                    pageStack.pop()
                                }
                            }
                        }
                        Rectangle {
                            anchors.centerIn: parent
                            width: Math.min(parent.width, parent.height) * 0.7
                            height: width
                            color: "transparent"
                            border.color: Theme.highlightColor
                            border.width: 2
                            radius: Theme.paddingSmall
                        }
                    }
                    Camera {
                        id: camera
                        onError: console.log("camera error:", error, errorString)
                    }
                    Label {
                        x: Theme.horizontalPageMargin
                        width: parent.width - 2*x
                        wrapMode: Text.Wrap
                        color: Theme.secondaryColor
                        text: qsTr("Point the camera at a QR code containing an http(s) subscription URL.")
                    }
                    Button {
                        anchors.horizontalCenter: parent.horizontalCenter
                        text: qsTr("Cancel")
                        onClicked: pageStack.pop()
                    }
                }
            }
        }
    }
    Component {
        id: groupsPage
        Page {
            SilicaListView {
                anchors.fill: parent
                model: core.groups
                header: PageHeader { title: qsTr("Proxy groups") }
                PullDownMenu { MenuItem { text: qsTr("Refresh groups"); onClicked: core.refreshGroups() } }
                ViewPlaceholder { enabled: core.groups.length === 0; text: qsTr("No proxy groups loaded") }
                delegate: BackgroundItem {
                    width: ListView.view.width
                    contentHeight: Theme.itemSizeSmall
                    Label {
                        anchors.verticalCenter: parent.verticalCenter
                        x: Theme.horizontalPageMargin
                        width: parent.width - 2*x
                        textFormat: Text.PlainText
                        elide: Text.ElideRight
                        text: modelData.label
                    }
                    onClicked: pageStack.push(nodesPage, {groupId: modelData.id})
                }
            }
        }
    }
    Component {
        id: nodesPage
        Page {
            id: nodes
            property string groupId
            property var group: findGroup(core.groups)
            function findGroup(list) {
                for (var i=0; i<list.length; i++) if (list[i].id === groupId) return list[i]
                return null
            }
            function anyMeasured() {
                if (!group) return false
                var m = group.members
                for (var i=0; i<m.length; i++) if (m[i].delay !== undefined) return true
                return false
            }
            Component.onCompleted: {
                if (core.ready && core.delayStatus.length === 0 && !anyMeasured())
                    core.testAllDelays(groupId)
            }
            SilicaListView {
                anchors.fill: parent
                model: nodes.group ? nodes.group.members : []
                header: Column {
                    width: parent.width
                    spacing: Theme.paddingSmall
                    PageHeader { title: qsTr("Proxy nodes") }
                    Label {
                        x: Theme.horizontalPageMargin
                        width: parent.width - 2*x
                        wrapMode: Text.Wrap
                        color: Theme.secondaryColor
                        text: core.delayStatus.length > 0
                              ? core.delayStatus
                              : (core.result.length > 0 ? core.result : qsTr("Tap 'Test all nodes' to see which ones work."))
                    }
                    Button {
                        anchors.horizontalCenter: parent.horizontalCenter
                        enabled: core.ready && core.delayStatus.length === 0
                        text: core.delayStatus.length > 0 ? qsTr("Testing...") : qsTr("Test all nodes")
                        onClicked: core.testAllDelays(nodes.groupId)
                    }
                    Button {
                        anchors.horizontalCenter: parent.horizontalCenter
                        visible: core.delayStatus.length > 0
                        text: qsTr("Cancel test")
                        onClicked: core.cancelDelayTests()
                    }
                }
                PullDownMenu {
                    MenuItem {
                        visible: core.ready
                        text: qsTr("Test all nodes")
                        onClicked: core.testAllDelays(nodes.groupId)
                    }
                    MenuItem {
                        visible: core.ready && core.delayStatus.length > 0
                        text: qsTr("Cancel test")
                        onClicked: core.cancelDelayTests()
                    }
                    MenuItem {
                        text: qsTr("Refresh list")
                        onClicked: core.refreshGroups()
                    }
                }
                delegate: ListItem {
                    id: row
                    contentHeight: Theme.itemSizeSmall
                    property string nodeId: modelData.id
                    property int ms: modelData.delay === undefined ? -2 : modelData.delay
                    onClicked: {
                        if (core.ready && nodes.group && nodes.group.selectable)
                            core.selectNode(nodes.groupId, row.nodeId)
                    }
                    Label {
                        id: nameLabel
                        anchors.verticalCenter: parent.verticalCenter
                        x: Theme.horizontalPageMargin
                        width: parent.width - 2*x - delayLabel.width - Theme.paddingMedium
                        textFormat: Text.PlainText
                        elide: Text.ElideRight
                        color: nodes.group && nodes.group.current === row.nodeId ? Theme.highlightColor : Theme.primaryColor
                        text: modelData.label
                    }
                    Label {
                        id: delayLabel
                        anchors.verticalCenter: parent.verticalCenter
                        anchors.right: parent.right
                        anchors.rightMargin: Theme.horizontalPageMargin
                        font.pixelSize: Theme.fontSizeSmall
                        text: row.ms === -2 ? qsTr("not tested") : row.ms === -1 ? qsTr("timeout") : row.ms < 0 ? qsTr("probe failed") : row.ms + " ms"
                        color: row.ms === -2 ? Theme.secondaryColor
                             : row.ms < 0 ? Theme.secondaryHighlightColor
                             : row.ms < 200 ? Theme.colorScheme === Theme.LightOnDark ? "#5ee8a8" : "#1a7f52"
                             : row.ms < 600 ? Theme.highlightColor : Theme.secondaryColor
                    }
                    menu: Component {
                        ContextMenu {
                            MenuItem {
                                visible: nodes.group && nodes.group.selectable
                                text: qsTr("Select node")
                                onClicked: core.selectNode(nodes.groupId, row.nodeId)
                            }
                            MenuItem {
                                text: qsTr("Test this node")
                                onClicked: core.testDelay(row.nodeId)
                            }
                        }
                    }
                }
            }
        }
    }
    Component {
        id: telemetryPage
        Page {
            id: telemetry
            property bool watching: status === PageStatus.Active && Qt.application.state === Qt.ApplicationActive
            onWatchingChanged: core.observeTelemetry(watching)
            Component.onDestruction: if (watching) core.observeTelemetry(false)
            SilicaListView {
                anchors.fill: parent
                model: core.logEntries
                header: Column {
                    width: parent.width
                    spacing: Theme.paddingMedium
                    PageHeader { title: qsTr("Traffic and logs") }
                    Label {
                        x: Theme.horizontalPageMargin
                        text: core.traffic || qsTr("Waiting for traffic samples")
                    }
                    Label {
                        x: Theme.horizontalPageMargin
                        width: parent.width - 2*x
                        wrapMode: Text.Wrap
                        color: Theme.secondaryColor
                        text: qsTr("Recent events. Addresses and raw log messages are hidden.")
                    }
                }
                PullDownMenu {
                    MenuItem {
                        visible: !core.telemetryConnected && core.ready
                        text: qsTr("Reconnect streams")
                        onClicked: core.observeTelemetry(telemetry.watching)
                    }
                }
                delegate: Label {
                    x: Theme.horizontalPageMargin
                    width: ListView.view.width - 2*x
                    height: Theme.itemSizeSmall
                    verticalAlignment: Text.AlignVCenter
                    textFormat: Text.PlainText
                    elide: Text.ElideRight
                    text: modelData
                }
            }
        }
    }
    Component {
        id: localProfilesPage
        Page {
            id: localProfiles
            property var files: []
            Component.onCompleted: files = core.localProfiles()
            SilicaListView {
                anchors.fill: parent
                model: localProfiles.files
                header: Column {
                    width: parent.width
                    PageHeader { title: qsTr("Profiles on device") }
                    Label {
                        x: Theme.horizontalPageMargin
                        width: parent.width - 2*x
                        wrapMode: Text.Wrap
                        color: Theme.secondaryColor
                        text: qsTr("YAML files in Downloads and Documents. Put a profile there, then tap it here.")
                    }
                }
                PullDownMenu {
                    MenuItem {
                        text: qsTr("Refresh")
                        onClicked: localProfiles.files = core.localProfiles()
                    }
                    MenuItem {
                        text: qsTr("Browse with file picker")
                        onClicked: pageStack.push(yamlPicker)
                    }
                }
                ViewPlaceholder {
                    enabled: localProfiles.files.length === 0
                    text: qsTr("No .yaml or .yml files found")
                }
                delegate: ListItem {
                    id: row
                    contentHeight: Theme.itemSizeLarge
                    property string filePath: modelData.path
                    Column {
                        x: Theme.horizontalPageMargin
                        width: parent.width - 2*x
                        anchors.verticalCenter: parent.verticalCenter
                        Label {
                            width: parent.width
                            textFormat: Text.PlainText
                            truncationMode: TruncationMode.Elide
                            text: modelData.name
                        }
                        Label {
                            width: parent.width
                            font.pixelSize: Theme.fontSizeExtraSmall
                            color: Theme.secondaryColor
                            text: modelData.folder + " - " + modelData.modified
                        }
                    }
                    onClicked: {
                        core.importYaml(filePath)
                        pageStack.pop()
                    }
                }
            }
        }
    }
    Component {
        id: yamlPicker
        FilePickerPage {
            title: qsTr("Select Clash YAML")
            nameFilters: ["*.yaml", "*.yml"]
            showSystemFiles: false
            onSelectedContentChanged: if (selectedContent.toString().length > 0) core.importYaml(selectedContent.toString())
        }
    }
    initialPage: Component {
        Page {
            SilicaFlickable {
                anchors.fill: parent
                contentHeight: controls.height + Theme.paddingLarge
                Column {
                    id: controls
                    width: parent.width
                    spacing: Theme.paddingMedium
                    PageHeader { title: qsTr("Sailproxy") }
                    Label {
                        x: Theme.horizontalPageMargin
                        text: core.status
                    }
                    ProgressBar {
                        width: parent.width - 2*x
                        x: Theme.horizontalPageMargin
                        visible: core.delayStatus.length > 0
                        minimumValue: 0
                        maximumValue: 100
                        value: core.delayProgress
                        label: qsTr("Measuring nodes: %1").arg(core.delayStatus)
                    }
                    Label {
                        x: Theme.horizontalPageMargin
                        color: Theme.secondaryColor
                        text: networkState.summary
                    }
                    Label {
                        x: Theme.horizontalPageMargin
                        color: Theme.secondaryColor
                        text: core.usingUpdatedCore ? qsTr("Updated Mihomo core") : qsTr("Bundled Mihomo core")
                    }
                    Label {
                        x: Theme.horizontalPageMargin
                        visible: core.ready
                        text: qsTr("Local proxy: %1").arg("127.0.0.1:" + core.proxyPort)
                    }
                    TextSwitch {
                        id: tunSwitch
                        width: parent.width
                        enabled: !core.running && !core.updating
                        checked: core.tunEnabled
                        property bool helperPresent: core.helperAvailable()
                        text: qsTr("Global VPN (ConnMan TUN)")
                        description: !checked
                            ? qsTr("Off. Local proxy only.")
                            : (helperPresent
                               ? qsTr("Uses system ConnMan VPN with isolated core and route protection.")
                               : qsTr("VPN components unavailable. Turn this off to start a local proxy."))
                        onCheckedChanged: core.tunEnabled = checked
                    }
                    ComboBox {
                        width: parent.width
                        enabled: !core.running && !core.updating
                        label: qsTr("Local DNS")
                        currentIndex: core.dnsPreset === "cloudflare" ? 1 : core.dnsPreset === "google" ? 2 : 0
                        menu: ContextMenu {
                            MenuItem { text: qsTr("Off"); onClicked: core.setDnsPreset("off") }
                            MenuItem { text: qsTr("Cloudflare DoH"); onClicked: core.setDnsPreset("cloudflare") }
                            MenuItem { text: qsTr("Google DoH"); onClicked: core.setDnsPreset("google") }
                        }
                    }
                    Label {
                        x: Theme.horizontalPageMargin
                        visible: core.dnsPort > 0
                        text: qsTr("Local DNS: %1").arg("127.0.0.1:" + core.dnsPort)
                    }
                    Button {
                        anchors.horizontalCenter: parent.horizontalCenter
                        enabled: !core.updating && !core.attached
                        text: core.attached ? qsTr("Managed by the service") : (core.running ? qsTr("Stop core") : qsTr("Start core"))
                        onClicked: { if (core.running) core.stop(); else core.start() }
                    }
                    Button {
                        anchors.horizontalCenter: parent.horizontalCenter
                        enabled: !core.running && !core.updating && !core.attached
                        text: qsTr("Import YAML")
                        onClicked: pageStack.push(localProfilesPage)
                    }
                    TextField {
                        id: subscriptionUrl
                        width: parent.width
                        enabled: !core.running && !core.updating
                        placeholderText: qsTr("Subscription URL (http or https)")
                        echoMode: TextInput.Password
                        inputMethodHints: Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase | Qt.ImhSensitiveData
                    }
                    TextField {
                        id: subscriptionPassword
                        width: parent.width
                        enabled: !core.running && !core.updating
                        placeholderText: qsTr("Decryption password (optional)")
                        echoMode: TextInput.Password
                        inputMethodHints: Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase | Qt.ImhSensitiveData
                    }
                    Button {
                        anchors.horizontalCenter: parent.horizontalCenter
                        enabled: !core.running && !core.updating
                        text: qsTr("Scan subscription QR")
                        onClicked: pageStack.push(scanPage)
                    }
                    Button {
                        anchors.horizontalCenter: parent.horizontalCenter
                        enabled: !core.running && !core.updating && subscriptionUrl.text.length > 0
                        text: qsTr("Import subscription")
                        onClicked: {
                            core.subscribe(subscriptionUrl.text, subscriptionPassword.text)
                            subscriptionUrl.text = ""
                            subscriptionPassword.text = ""
                        }
                    }
                    Button {
                        anchors.horizontalCenter: parent.horizontalCenter
                        enabled: !core.running && !core.updating && core.hasSubscription
                        text: qsTr("Update subscription")
                        onClicked: core.refreshSubscription()
                    }
                    Label {
                        x: Theme.horizontalPageMargin
                        visible: core.hasSubscription && core.profileTitle.length > 0
                        width: parent.width - 2*x
                        truncationMode: TruncationMode.Elide
                        textFormat: Text.PlainText
                        text: core.profileTitle
                    }
                    Label {
                        x: Theme.horizontalPageMargin
                        visible: core.hasSubscription && core.subscriptionInfo.length > 0
                        width: parent.width - 2*x
                        wrapMode: Text.Wrap
                        color: Theme.secondaryColor
                        textFormat: Text.PlainText
                        text: core.subscriptionInfo
                    }
                    Label {
                        x: Theme.horizontalPageMargin
                        visible: core.nodeCount > 0
                        text: qsTr("Node links: %1").arg(core.nodeCount)
                    }
                    TextField {
                        id: nodeLink
                        width: parent.width
                        enabled: !core.running && !core.updating
                        placeholderText: qsTr("Proxy node link")
                        echoMode: TextInput.Password
                        inputMethodHints: Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase | Qt.ImhSensitiveData
                    }
                    Button {
                        anchors.horizontalCenter: parent.horizontalCenter
                        enabled: !core.running && !core.updating && nodeLink.text.length > 0
                        text: qsTr("Add node link")
                        onClicked: { core.importNode(nodeLink.text); nodeLink.text = "" }
                    }
                    Button {
                        anchors.horizontalCenter: parent.horizontalCenter
                        enabled: core.ready
                        text: qsTr("Proxy groups")
                        onClicked: { core.refreshGroups(); pageStack.push(groupsPage) }
                    }
                    Button {
                        anchors.horizontalCenter: parent.horizontalCenter
                        enabled: core.ready
                        text: qsTr("Traffic and logs")
                        onClicked: pageStack.push(telemetryPage)
                    }
                    Repeater {
                        model: ["rule", "global", "direct"]
                        Button {
                            anchors.horizontalCenter: parent.horizontalCenter
                            enabled: core.ready
                            text: index === 0 ? qsTr("Rule") : index === 1 ? qsTr("Global") : qsTr("Direct")
                            onClicked: core.setMode(modelData)
                        }
                    }
                }
            }
        }
    }
}
