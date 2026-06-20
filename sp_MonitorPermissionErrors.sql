USE [DBAdmin]
GO

CREATE OR ALTER PROCEDURE [dbo].[sp_MonitorPermissionErrors]
    @XEOffsetsTable NVARCHAR(4000) = 'dbo.MonitorPermissionErrorsXEOffsets',
    @XEFileLocation NVARCHAR(4000) = NULL,
    @FiltersTable NVARCHAR(4000) = 'dbo.MonitorPermissionErrorsFilters',
    @EmailAlerts BIT = 1,
    @EmailSubject NVARCHAR(1000) = NULL,
    @EmailRecipients NVARCHAR(4000) = NULL,
    @DBMailProfileName sysname = N'SQLAlertsProfile',
    @DBMailOperatorName sysname = N'SQLAlertsOperator',
	@XEMaxFileSizeMB INT = 128,
	@XEMaxRolloverFiles INT = 8,
    @RecreateXESession BIT = 0,
    @Debug BIT = 0
AS
BEGIN
/*
sp_MonitorPermissionErrors by DataPaws - https://datapawsconsulting.com
Version: v1.0.0 - 06/20/2026
Documentation: https://datapawsconsulting.com/resources/sp_MonitorPermissionErrors
GitHub: https://github.com/DataPaws/sp_MonitorPermissionErrors

Description:
    This procedure monitors SQL Server permission and login errors via Extended Events with configurable filters and summarized email alerts.

Parameters:
    @XEOffsetsTable             Table to persist XE file offsets for incremental event processing - default: dbo.MonitorPermissionErrorsXEOffsets
    @XEFileLocation             NULL = SQL error log directory, or specify custom path for XE event files
    @FiltersTable               Table containing filter rules for suppressing/including permission errors - default: dbo.MonitorPermissionErrorsFilters
    @EmailAlerts                0 = Disabled, 1 = Send email alerts when permission errors detected
    @EmailSubject               NULL = default of 'ServerName - Permission Errors'
    @EmailRecipients            NULL = default of the email assigned to the SQL Agent Operator, Comma-separated email addresses, 
    @DBMailProfileName          Database Mail profile for sending alerts - default: SQLAlertsProfile
    @DBMailOperatorName         SQL Agent operator name for recipients - default: SQLAlertsOperator
    @XEMaxFileSizeMB            Maximum size in MB for each XE file before rollover - default: 128
    @XEMaxRolloverFiles         Maximum number of XE rollover files to retain - default: 8
    @RecreateXESession          0 = Use existing XE session if present, 1 = Drop and recreate XE session on execution
    @Debug                      0 = Execute normally, 1 = Print generated SQL without execution

Filter Table Columns:
    filter_name                 Friendly name describing the purpose of the filter
    error_number                Specific SQL error number to match, NULL = match all
    severity                    SQL severity level to match, NULL = match all
    login                       SQL login / username to match, NULL = match all
    hostname                    Client host name to match, NULL = match all
    database_name               Database name where error occurred, NULL = match all
    application                 Client application name, NULL = match all
    message_pattern             Pattern match the message column (supports LIKE with % wildcards), NULL = match all
    threshold                   Number of occurrences of each unique combination of (message, username, client_hostname, client_app_name, database_name, error_number, and severity) required within the time window before triggering alert, NULL = alert on every occurrence
    filter_action 	            EXCLUDE to suppress alerts matching this filter
                                INCLUDE to only allow alerts matching this filter
                                Multiple INCLUDE filters use OR logic — an event only needs to match ONE of them to pass
                                INCLUDE filters are processed first, then any subsequent EXCLUDE filters are applied to the remaining results
    is_active                   0 = Disabled filter, 1 = Active filter

Examples Filters:
    -- Exclude login 'user1' from Login Failure (Error 18456) alerts
    INSERT INTO dbo.MonitorPermissionErrorsFilters (filter_name, error_number, login, filter_action)
    VALUES ('Exclude user1 login failures', 18456, 'user1', 'EXCLUDE');

    -- Exclude login 'user1' from application 'MyApp' from any alerts
    INSERT INTO dbo.MonitorPermissionErrorsFilters (filter_name, login, application, filter_action)
    VALUES ('Exclude user1 from MyApp', 'user1', 'MyApp', 'EXCLUDE');

    -- Exclude login failures that have occurred 5 or more times since the last run
    INSERT INTO dbo.MonitorPermissionErrorsFilters (filter_name, threshold, filter_action)
    VALUES ('Login Failure Threshold', 5, 'INCLUDE');

    -- Include ONLY errors from 'user1' (Alert on nothing else)
    INSERT INTO dbo.MonitorPermissionErrorsFilters (filter_name, login, filter_action)
    VALUES ('Monitor user1 only', 'user1', 'INCLUDE');

Example Usage:
    -- Basic usage with defaults (uses default directories and sends alerts using default values for datbase mail profile and operator)
    EXEC dbo.sp_MonitorPermissionErrors;

    -- Custom XE file location and custom email recipients
    EXEC dbo.sp_MonitorPermissionErrors 
        @XEFileLocation = 'D:\SQLExtendedEvents\',
        @EmailRecipients = 'dba@company.com;alerts@company.com';

    -- Disable email alerts, debug mode to view generated SQL
    EXEC dbo.sp_MonitorPermissionErrors 
        @EmailAlerts = 0,
        @Debug = 1;

    -- Use custom tables for offsets and filters
    EXEC dbo.sp_MonitorPermissionErrors 
        @XEOffsetsTable = 'dbo.CustomXEOffsets',
        @FiltersTable = 'dbo.CustomFilters';
*/
BEGIN TRY
    SET NOCOUNT ON;

    DECLARE @SQL NVARCHAR(MAX),
            @XEWildCard NVARCHAR(4000),
            @LastFile NVARCHAR(4000),
            @LastOffset BIGINT,
            @Recipients NVARCHAR(MAX),
            @NewFile NVARCHAR(4000),
            @NewOffset BIGINT,
            @SQLVersion	AS tinyint = (@@microsoftversion / 0x1000000) & 0xff;
    
    IF @EmailSubject IS NULL
    BEGIN
        SET @EmailSubject =  @@SERVERNAME + ' - Permission Errors';
    END

    IF @EmailRecipients IS NULL
    BEGIN
        SET @Recipients = (SELECT TOP (1) [email_address] FROM msdb.dbo.sysoperators WHERE [name] = @DBMailOperatorName);
    END
    ELSE
    BEGIN
        SET @Recipients = @EmailRecipients;
    END

    IF @Recipients IS NULL AND @EmailAlerts = 1
    BEGIN
        RAISERROR('Email alerts are enabled but no recipients are specified.',16,1);
        RETURN;
    END

    IF @XEOffsetsTable IS NULL
    BEGIN
        RAISERROR('No Extended Event Offsets Table was specified.', 16, 1) WITH NOWAIT;
        RETURN;
    END

    IF @FiltersTable IS NULL
    BEGIN
        RAISERROR('No Filter Table was specified.', 16, 1) WITH NOWAIT;
        RETURN;
    END

    -- Use Error Log Location for XE Session File by Default
    IF @XEFileLocation IS NULL
    BEGIN
        SET @XEFileLocation = REPLACE(CONVERT(NVARCHAR(MAX), SERVERPROPERTY('ErrorLogFileName')), '\ERRORLOG', '')
    END

    IF @RecreateXESession = 1
    BEGIN
        IF @Debug = 1
        BEGIN
            PRINT 'Attempting to drop and recreate the Extended Event session.';
            PRINT 'DROP EVENT SESSION [MonitorPermissionErrors] ON SERVER;' + NCHAR(10); 
        END
        ELSE
        BEGIN
            DROP EVENT SESSION [MonitorPermissionErrors] ON SERVER;
            PRINT 'Dropped Extended Event Session, will attempt to recreate.';
        END
    END

    IF NOT EXISTS (SELECT 1 FROM [master].[sys].[server_event_sessions] WHERE [name] = 'MonitorPermissionErrors')
    BEGIN
        SET @SQL = CAST('' AS NVARCHAR(MAX)) + N'CREATE EVENT SESSION [MonitorPermissionErrors] ON SERVER 
        ADD EVENT sqlserver.error_reported(
            ACTION(sqlserver.client_app_name,sqlserver.client_hostname,sqlserver.database_name,sqlserver.nt_username,sqlserver.session_id,sqlserver.sql_text,sqlserver.username)
            WHERE [sqlserver].[not_equal_i_sql_unicode_string]([sqlserver].[client_app_name],N''Microsoft SQL Server Management Studio - Transact-SQL IntelliSense'')
            AND ([error_number]=(229)
            OR [error_number]=(230)
	        OR [error_number]=(262)
            OR [error_number]=(300)
	        OR [error_number]=(373)
            OR [error_number]=(916)
	        OR [error_number]=(1971)
	        OR [error_number]=(1972)
	        OR [error_number]=(1991)
	        OR [error_number]=(2104)
	        OR [error_number]=(2557)
	        OR [error_number]=(2571)
            OR [error_number]=(3110)
            OR [error_number]=(4602)
            OR [error_number]=(4618)
            OR [error_number]=(4834)
            OR [error_number]=(5301)
            OR [error_number]=(5304)
            OR [error_number]=(5812)
	        OR [error_number]=(6004)
            OR [error_number]=(6102)
            OR [error_number]=(6281)
	        OR [error_number]=(7666)
	        OR [error_number]=(7827)
	        OR [error_number]=(7983)
	        OR [error_number]=(7994)
	        OR [error_number]=(8189)
	        OR [error_number]=(8401)
	        OR [error_number]=(8494)
	        OR [error_number]=(9010)
	        OR [error_number]=(9011)
	        OR [error_number]=(9205)
	        OR [error_number]=(9939)
	        OR [error_number]=(10517)
	        OR [error_number]=(10518)
	        OR [error_number]=(10531)
	        OR [error_number]=(10901)
	        OR [error_number]=(11010)
	        OR [error_number]=(11045)
	        OR [error_number]=(11211)
	        OR [error_number]=(11215)
	        OR [error_number]=(11423)
	        OR [error_number]=(12421)
	        OR [error_number]=(13538)
	        OR [error_number]=(13937)
	        OR [error_number]=(14126)
	        OR [error_number]=(14260)
	        OR [error_number]=(14631)
	        OR [error_number]=(15247)
	        OR [error_number]=(15622)
	        OR [error_number]=(15719)
	        OR [error_number]=(16538)
	        OR [error_number]=(18471)
	        OR [error_number]=(20618)
	        OR [error_number]=(20623)
	        OR [error_number]=(21049)
	        OR [error_number]=(21050)
	        OR [error_number]=(21093)
	        OR [error_number]=(21752)
	        OR [error_number]=(22702)
	        OR [error_number]=(23624)
	        OR [error_number]=(25038)
	        OR [error_number]=(27178)
	        OR [error_number]=(27206)
	        OR [error_number]=(27209)
	        OR [error_number]=(27219)
	        OR [error_number]=(27223)
	        OR [error_number]=(27232)
	        OR [error_number]=(27236)
	        OR [error_number]=(27238)
	        OR [error_number]=(27239)
	        OR [error_number]=(28006)
	        OR [error_number]=(28034)
	        OR [error_number]=(28056)
	        OR [error_number]=(28101)
	        OR [error_number]=(30044)
	        OR [error_number]=(30047)
	        OR [error_number]=(31003)
	        OR [error_number]=(33228)
	        OR [error_number]=(33428)
	        OR [error_number]=(38002)
	        OR [error_number]=(41363)
	        OR [error_number]=(45137)
	        OR [error_number]=(45189)
            )
            OR ([error_number]=(18456)
            AND [state] > 1)
            ) ADD TARGET package0.event_file
        (SET filename=N''' + @XEFileLocation + '\MonitorPermissionErrors.xel''
        ,max_file_size=(' + CAST(@XEMaxFileSizeMB AS NVARCHAR(10)) + '),max_rollover_files=(' + CAST(@XEMaxRolloverFiles AS NVARCHAR(10)) + '))
        WITH (STARTUP_STATE=ON)

        ALTER EVENT SESSION [MonitorPermissionErrors] ON SERVER STATE = START;'

        IF @Debug = 1
        BEGIN
            SELECT @SQL;
        END
        ELSE
        BEGIN
            EXEC sp_executesql @SQL;
            PRINT 'Successfully created Extended Event Session.'
        END
        RETURN
    END
    -- Check if the XE Session is running, if not start it
    ELSE IF NOT EXISTS (SELECT 1 FROM sys.dm_xe_sessions WHERE name = 'MonitorPermissionErrors')
    BEGIN
        ALTER EVENT SESSION [MonitorPermissionErrors] ON SERVER STATE = START;
        
        -- Check again and fail if still not running
        IF NOT EXISTS (SELECT 1 FROM sys.dm_xe_sessions WHERE name = 'MonitorPermissionErrors')
        BEGIN 
            RAISERROR('The extended event session is not running.', 16, 1) WITH NOWAIT;
            RETURN;
        END
    END

IF OBJECT_ID(@XEOffsetsTable) IS NULL
BEGIN
    IF @XEOffsetsTable IS NOT NULL
    BEGIN
        SET @XEOffsetsTable
            = COALESCE(QUOTENAME(PARSENAME(@XEOffsetsTable, 3)) + '.', '')
              + COALESCE(QUOTENAME(PARSENAME(@XEOffsetsTable, 2)) + '.', '')
              + COALESCE(QUOTENAME(PARSENAME(@XEOffsetsTable, 1)), '');

        IF COALESCE(RTRIM(@XEOffsetsTable), '') = ''
        BEGIN
            RAISERROR('The extended event offsets table input parameter is not properly formatted.', 16, 1) WITH NOWAIT;
            RETURN;
        END

        SET @SQL
            = N'
                CREATE TABLE ' + @XEOffsetsTable
              + ' (
					file_name NVARCHAR(4000),
					file_offset BIGINT
			    );';

        IF @Debug = 1
        BEGIN
            PRINT @SQL;
        END
        ELSE
        BEGIN
            EXEC sp_executesql @SQL;
        END
    END
END

    -- Check if the XE Offsets Table has any rows, if not populate with NULL, NULL
    DECLARE @RowCount INT;

    SET @SQL = N'SELECT @RowCountOUT = COUNT(*) FROM ' + @XEOffsetsTable + ';';

    IF @Debug = 1
    BEGIN
        PRINT @SQL;
    END

    EXEC sp_executesql @SQL,
                       N'@RowCountOUT INT OUTPUT',
                       @RowCountOUT = @RowCount OUTPUT;

    IF @RowCount = 0
    BEGIN
        SET @SQL = N'INSERT INTO ' + @XEOffsetsTable + ' 
                VALUES (NULL, NULL);';

        IF @Debug = 1
        BEGIN
            PRINT @SQL;
        END
        ELSE
        BEGIN
            EXEC sp_executesql @SQL;
        END
    END

    IF @FiltersTable IS NOT NULL
    BEGIN
        SET @FiltersTable =
            COALESCE(QUOTENAME(PARSENAME(@FiltersTable, 3)) + '.', '') +
            COALESCE(QUOTENAME(PARSENAME(@FiltersTable, 2)) + '.', '') +
            COALESCE(QUOTENAME(PARSENAME(@FiltersTable, 1)), '');
       
        IF COALESCE(RTRIM(@FiltersTable), '') = ''
        BEGIN
            RAISERROR('The filter table input parameter is not properly formatted.', 16, 1) WITH NOWAIT;
            RETURN;
        END
    
        IF OBJECT_ID(@FiltersTable) IS NULL
        BEGIN
            SET @SQL = N'
                CREATE TABLE ' + @FiltersTable + '
                    (
                        [filter_id] INT IDENTITY(1, 1) PRIMARY KEY,
                        [filter_name] NVARCHAR(256) NOT NULL,
                        [error_number] INT NULL,
                        [severity] INT NULL,
                        [login] NVARCHAR(128) NULL,
                        [hostname] NVARCHAR(256) NULL,
                        [database_name] NVARCHAR(128) NULL,
                        [application] NVARCHAR(256) NULL,
                        [message_pattern] NVARCHAR(512) NULL,
                        [filter_action] CHAR(7) NOT NULL DEFAULT ''EXCLUDE'',
                        [threshold] INT NULL,
                        [is_active] BIT NOT NULL DEFAULT 1,
                        [created_date] DATETIME2(0) NOT NULL DEFAULT GETDATE()
                    );

                CREATE NONCLUSTERED INDEX [IX_IsActive_Action_Includes] ON ' + @FiltersTable + ' ([is_active], [filter_action]) INCLUDE ([error_number], [severity], [login], [hostname], [database_name], [application], [message_pattern])
                WHERE ([is_active] = 1)
            ';

            IF @Debug = 1
            BEGIN
                PRINT @SQL;
            END
            ELSE
            BEGIN
                EXEC sp_executesql @SQL;
            END
        END
    END

    SET @XEWildCard = @XEFileLocation + '\MonitorPermissionErrors*.xel'

    SET @SQL = N'SELECT 
        @LastFile = [file_name],
        @LastOffset = [file_offset]
        FROM ' + @XEOffsetsTable + ';
    ';

    EXEC sp_executesql
        @SQL, N'@LastFile NVARCHAR(4000) OUTPUT,
                @LastOffset BIGINT OUTPUT',
        @LastFile = @LastFile OUTPUT,
        @LastOffset = @LastOffset OUTPUT;

    IF @Debug = 1
    BEGIN
        PRINT 'LastFile: ' + ISNULL(@LastFile,'NULL');
        PRINT 'LastOffset: ' + ISNULL(CAST(@LastOffset AS VARCHAR(50)),'NULL') + NCHAR(10);
    END

    IF @SQLVersion > 13
    BEGIN
        SET @SQL = N'
        IF @LastFileParam IS NOT NULL
        AND NOT EXISTS (
            SELECT 1
            FROM sys.dm_os_enumerate_filesystem(@XEFileLocationParam, N''*.xel'')
            WHERE [full_filesystem_path] = @LastFileParam
        )
        BEGIN
            SELECT TOP (1)
                @NewFileOUT = [file_name],
                @NewOffsetOUT = [file_offset]
            FROM sys.fn_xe_file_target_read_file (
                @XEWildCardParam,
                NULL,
                NULL,
                NULL
            )
            ORDER BY CONVERT(datetime2(7), timestamp_utc), [file_offset];

            IF @NewFileOUT IS NULL OR @NewOffsetOUT IS NULL
            BEGIN
                RAISERROR(''No file or offset was found, resetting to NULL'', 0, 1) WITH NOWAIT;

                UPDATE ' + @XEOffsetsTable + '
                SET file_name = NULL,
                    file_offset = NULL;
            END
            ELSE
            BEGIN
                UPDATE ' + @XEOffsetsTable + '
                SET file_name = @NewFileOUT,
                    file_offset = @NewOffsetOUT;
            END
        END
        ';

        IF @Debug = 1
        BEGIN
            PRINT @SQL;
        END
        ELSE
        BEGIN
            EXEC sp_executesql
                @SQL,
                N'@LastFileParam NVARCHAR(4000), @XEFileLocationParam NVARCHAR(4000), @XEWildCardParam NVARCHAR(4000), @NewFileOUT NVARCHAR(4000) OUTPUT, @NewOffsetOUT BIGINT OUTPUT',
                @LastFileParam = @LastFile,
                @XEFileLocationParam = @XEFileLocation,
                @XEWildCardParam = @XEWildCard,
                @NewFileOUT = @NewFile OUTPUT,
                @NewOffsetOUT = @NewOffset OUTPUT;
        END
    END

    DECLARE @Results TABLE (
        [latest_event_time] DATETIME2(3) NOT NULL,
        [error_number] INT NOT NULL,
        [severity] INT NOT NULL,
        [message] NVARCHAR(MAX) NOT NULL,
        [username] SYSNAME NULL,
        [database_name] SYSNAME NULL,
        [client_hostname] SYSNAME NULL,
        [client_app_name] NVARCHAR(256) NULL,
        [error_count] INT NULL
    );

    DROP TABLE IF EXISTS #LatestOffset;

    CREATE TABLE #LatestOffset (
        [file_name] NVARCHAR(4000) NOT NULL,
        [file_offset] BIGINT NOT NULL
    );

    DROP TABLE IF EXISTS #XESessionData;

    CREATE TABLE #XESessionData (
        [event_data] XML NOT NULL,
        [file_name] NVARCHAR(260) NOT NULL,
        [file_offset] BIGINT NOT NULL
    );

    SET @SQL = N'
        INSERT INTO #XESessionData ([event_data], [file_name], [file_offset])
        SELECT CONVERT(xml, [event_data]),
               [file_name],
               [file_offset]
        FROM sys.fn_xe_file_target_read_file
        (
            ''' + @XEWildCard + ''',
            NULL,
            ' + CASE 
                    WHEN @LastFile IS NULL THEN 'NULL'
                    ELSE '''' + @LastFile + ''''
                 END + ',
            ' + ISNULL(CAST(@LastOffset AS NVARCHAR(MAX)), 'NULL') + '
        )

        INSERT INTO #LatestOffset ([file_name], [file_offset])
        SELECT TOP (1) [file_name], [file_offset]
        FROM #XESessionData
        ORDER BY file_name DESC, file_offset DESC'
        + NCHAR(10) +N'
        ;WITH EventData AS (
            SELECT
                [file_name],
                [file_offset],
                [event_data].value(''(event/@timestamp)[1]'', ''datetime2(3)'') AS event_time_utc,
                [event_data].value(''(event/data[@name="error_number"]/value)[1]'', ''int'') AS error_number,
                [event_data].value(''(event/data[@name="severity"]/value)[1]'', ''int'') AS severity,
                [event_data].value(''(event/data[@name="message"]/value)[1]'', ''nvarchar(max)'') AS message,
                [event_data].value(''(event/action[@name="username"]/value)[1]'', ''sysname'') AS username,
                [event_data].value(''(event/action[@name="session_id"]/value)[1]'', ''int'') AS session_id,
                [event_data].value(''(event/action[@name="database_name"]/value)[1]'', ''sysname'') AS database_name,
                [event_data].value(''(event/action[@name="client_hostname"]/value)[1]'', ''sysname'') AS client_hostname,
                [event_data].value(''(event/action[@name="client_app_name"]/value)[1]'', ''nvarchar(256)'') AS client_app_name
            FROM #XESessionData
        ),
        NormalizedEvents AS (
            SELECT
                e.[event_time_utc],
                e.[error_number],
                e.[severity],
                e.[message],
                CASE 
                    WHEN e.[username] IS NOT NULL THEN e.[username]
                    WHEN e.[error_number] = 18456 AND CHARINDEX(''Login failed for user '''''', e.[message]) > 0 THEN 
                        SUBSTRING(
                            e.[message],
                            CHARINDEX(''Login failed for user '''''', e.[message]) + 23, 
                            CHARINDEX('''''''', e.[message], CHARINDEX(''Login failed for user '''''', e.[message]) + 23) 
                            - (CHARINDEX(''Login failed for user '''''', e.[message]) + 23)
                        )
                    ELSE NULL
                END AS [username],
                e.[session_id],
                e.[database_name],
                CASE 
                    WHEN e.[client_hostname] <> '''' THEN e.[client_hostname]
                    WHEN e.[error_number] = 18456 AND CHARINDEX(''[CLIENT: '', e.[message]) > 0 
                        THEN SUBSTRING(
                            e.[message],
                            CHARINDEX(''[CLIENT: '', e.[message]) + 9,
                            CHARINDEX('']'', e.[message], CHARINDEX(''[CLIENT: '', e.[message])) 
                            - (CHARINDEX(''[CLIENT: '', e.[message]) + 9)
                        )
                    ELSE NULL
                END AS [client_hostname],
                CASE 
                    WHEN e.[client_app_name] <> '''' THEN e.[client_app_name]
                    ELSE NULL
                END AS [client_app_name]
            FROM EventData e
        ),
        AggregatedEvents AS (
            SELECT
                MAX(ne.[event_time_utc]) AS latest_event_time,
                ne.[error_number],
                ne.[severity],
                ne.[message],
                ne.[username],
                ne.[database_name],
                ne.[client_hostname],
                ne.[client_app_name],
                COUNT(*) AS error_count
            FROM NormalizedEvents ne
            GROUP BY
                ne.[message],
                ne.[username],
                ne.[client_hostname],
                ne.[client_app_name],
                ne.[database_name],
                ne.[error_number],
                ne.[severity]
        )
        SELECT *
        FROM AggregatedEvents ae
        WHERE 
        (
            NOT EXISTS (
                SELECT 1 FROM ' + @FiltersTable + ' 
                WHERE filter_action = ''INCLUDE'' AND is_active = 1
            )
            OR
            EXISTS (
                SELECT 1
                FROM ' + @FiltersTable + ' f
                WHERE f.[is_active] = 1
                AND f.[filter_action] = ''INCLUDE''
                AND (f.[error_number] IS NULL OR f.[error_number] = ae.[error_number])
                AND (f.[severity] IS NULL OR f.[severity] = ae.[severity])
                AND (f.[login] IS NULL OR f.[login] = ae.[username])
                AND (f.[hostname] IS NULL OR f.[hostname] = ae.[client_hostname])
                AND (f.[database_name] IS NULL OR f.[database_name] = ae.[database_name])
                AND (f.[application] IS NULL OR f.[application] = ae.[client_app_name])
                AND (f.[message_pattern] IS NULL OR ae.[message] LIKE f.[message_pattern])
                AND (f.[threshold] IS NULL OR ae.error_count >= f.[threshold])
            )
        )
        AND NOT EXISTS (
            SELECT 1
            FROM ' + @FiltersTable + ' f
            WHERE f.[is_active] = 1
            AND f.[filter_action] = ''EXCLUDE''
            AND (f.[error_number] IS NULL OR f.[error_number] = ae.[error_number])
            AND (f.[severity] IS NULL OR f.[severity] = ae.[severity])
            AND (f.[login] IS NULL OR f.[login] = ae.[username])
            AND (f.[hostname] IS NULL OR f.[hostname] = ae.[client_hostname])
            AND (f.[database_name] IS NULL OR f.[database_name] = ae.[database_name])
            AND (f.[application] IS NULL OR f.[application] = ae.[client_app_name])
            AND (f.[message_pattern] IS NULL OR ae.[message] LIKE f.[message_pattern])
            AND (f.[threshold] IS NULL OR ae.error_count < f.[threshold])
        );'

    IF @Debug = 1
    BEGIN
        SELECT N'
        DROP TABLE IF EXISTS #XESessionData;
        CREATE TABLE #XESessionData (
            [event_data] XML NOT NULL,
            [file_name] NVARCHAR(260) NOT NULL,
            [file_offset] BIGINT NOT NULL
        ); 

        DROP TABLE IF EXISTS #LatestOffset;
        CREATE TABLE #LatestOffset (
            [file_name] NVARCHAR(4000) NOT NULL,
            [file_offset] BIGINT NOT NULL
        );' + NCHAR(10) + @SQL;
    END

    INSERT INTO @Results
    EXEC sp_executesql @SQL

    IF @EmailAlerts = 1
    BEGIN
        DECLARE @Body NVARCHAR(MAX);

        IF EXISTS (SELECT 1 FROM @Results)
        BEGIN
            SET @Body = 
            N'<html><body>' +
            N'<h3>' + @@SERVERNAME + ' - SQL Server Permission Errors</h3>' +
            N'<table border="1" cellpadding="5" cellspacing="0" style="border-collapse:collapse;">' +
            N'<tr style="background-color:#f2f2f2;">
                <th>Error Message</th>
                <th>Login</th>
                <th>Database</th>
                <th>Application</th>
                <th>Client Hostname</th>
                <th>Error Count</th>
                <th>Latest Error</th>
            </tr>' +

            (
                SELECT
                    N'<tr>' +
                    N'<td>' + ISNULL([message], '') + N'</td>' +
                    N'<td>' + ISNULL([username], '') + N'</td>' +
                    N'<td>' + ISNULL([database_name], '') + N'</td>' +
                    N'<td>' + ISNULL([client_app_name], '') + N'</td>' +
                    N'<td>' + ISNULL([client_hostname], '') + N'</td>' +
                    N'<td>' + CAST([error_count] AS NVARCHAR(20)) + N'</td>' +
                    N'<td>' + CONVERT(
                        NVARCHAR(23),
                        DATEADD(
                            MINUTE,
                            DATEPART(TZOFFSET, SYSDATETIMEOFFSET()),
                            [latest_event_time]
                        ),
                        121
                    ) + N'</td>'
                            +
                    N'</tr>'
                FROM @Results
                ORDER BY [error_count] DESC
                FOR XML PATH(''), TYPE
            ).value('.', 'nvarchar(max)')

            + N'</table></body></html>';

            IF @Debug = 1
            BEGIN
                PRINT 'DBMailProfileName: ' + @DBMailProfileName;
                PRINT 'EmailRecipients: ' + @Recipients;
                PRINT 'EmailSubject: ' + @EmailSubject;
                PRINT 'EmailBody: ' + @Body + NCHAR(10);
            END
            ELSE
            BEGIN
                EXEC msdb.dbo.sp_send_dbmail
                    @profile_name = @DBMailProfileName,
                    @recipients = @Recipients,
                    @subject = @EmailSubject,
                    @body_format = 'HTML',
                    @body = @Body;
            END
        END
    END

    SELECT
        @NewFile = [file_name],
        @NewOffset = [file_offset]
    FROM #LatestOffset

    IF @NewFile IS NOT NULL AND @NewOffset IS NOT NULL
    BEGIN
        SET @SQL = N'UPDATE ' + @XEOffsetsTable + '
            SET [file_name] = @NewFile,
                [file_offset] = @NewOffset;
        ';

        IF @Debug = 1
        BEGIN
            PRINT 'XEWildcard: ' + @XEWildCard + NCHAR(10);
            PRINT 'Latest file and offset would be updated to:';
            PRINT 'NewFile: ' + ISNULL(@NewFile,'NULL');
            PRINT 'NewOffset: ' + ISNULL(CAST(@NewOffset AS VARCHAR(50)),'NULL') + NCHAR(10);
            PRINT @SQL;
        END
        ELSE
        BEGIN
            EXEC sp_executesql
                @SQL,
                N'@NewFile NVARCHAR(4000), @NewOffset BIGINT',
                @NewFile = @NewFile,
                @NewOffset = @NewOffset;
        END
    END
END TRY
BEGIN CATCH
    THROW;
END CATCH
END
GO
